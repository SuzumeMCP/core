package jobs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// Options configures New.
type Options struct {
	Store *store.Store
	Clock platform.Clock
	// Authz is the single authorization engine. nil builds one on Store/Clock.
	Authz *authz.Engine
	// IDGen overrides the ID generator (tests).
	IDGen *platform.Generator
	// ContentDir holds /content chunk files (default <data_dir>/job_content).
	ContentDir string
	// ApprovalTTL overrides the default pending-approval lifetime (seconds).
	ApprovalTTL int64
	// Events publishes job.finished / approval.resolved inside the same
	// DomainTx as the state change (required; *events.Service satisfies it).
	Events EventPublisher
}

// Service is the PR-12 job domain. It is safe for concurrent use; every state
// transition of a job runs inside one store.WithDomainTx transaction.
type Service struct {
	st          *store.Store
	clock       platform.Clock
	authz       *authz.Engine
	gen         *platform.Generator
	contentDir  string
	approvalTTL int64
	events      EventPublisher

	hookMu   sync.RWMutex
	onResult ResultHook
}

// ResultHook is called after a Node result has been accepted and committed.
// It runs outside any transaction; notifyResult recovers a panicking hook so a
// follow-up can never break POST /node/v0/jobs/{id}/result.
type ResultHook func(ctx context.Context, nodeID, jobID, state string)

// SetResultHook installs (or clears) the result hook (wiring time only).
func (s *Service) SetResultHook(h ResultHook) {
	s.hookMu.Lock()
	s.onResult = h
	s.hookMu.Unlock()
}

// notifyResult invokes the installed result hook, if any.
func (s *Service) notifyResult(ctx context.Context, nodeID, jobID, state string) {
	s.hookMu.RLock()
	h := s.onResult
	s.hookMu.RUnlock()
	if h == nil {
		return
	}
	defer func() { _ = recover() }()
	h(ctx, nodeID, jobID, state)
}

// New builds the job service. A nil Store is a programming error and is
// rejected with an error so wiring fails fast.
func New(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, errors.New("CO_CFG101").WithDetail("jobs: store is required")
	}
	if opts.Events == nil {
		// PR-E3: a job that reaches a terminal state must publish its
		// job.finished event in the same transaction; refusing a nil
		// publisher keeps a wiring mistake from silently dropping events.
		return nil, errors.New("CO_CFG101").WithDetail("jobs: events publisher is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	eng := opts.Authz
	if eng == nil {
		eng = authz.New(opts.Store, clock)
	}
	gen := opts.IDGen
	if gen == nil {
		gen = platform.NewGenerator(clock)
	}
	dir := strings.TrimSpace(opts.ContentDir)
	if dir == "" {
		dir = filepath.Join(opts.Store.DataDir(), "job_content")
	}
	ttl := opts.ApprovalTTL
	if ttl <= 0 {
		ttl = DefaultApprovalTTLSeconds
	}
	return &Service{st: opts.Store, clock: clock, authz: eng, gen: gen, contentDir: dir, approvalTTL: ttl, events: opts.Events}, nil
}

func (s *Service) nowUnix() int64 { return s.clock.Now().Unix() }
func (s *Service) now() time.Time { return s.clock.Now().UTC() }

// Now returns the service clock time (tests and callers that need the same
// tick as the domain).
func (s *Service) Now() time.Time { return s.now() }

// limits reads content_max_bytes / events_max_bytes_per_job /
// max_events_per_job from the settings document, falling back to the
// defaults of guardrails.DefaultSettings.
func (s *Service) limits(ctx context.Context) Limits {
	out := DefaultLimits()
	doc, err := s.st.ConfigDocGet(ctx, "settings")
	if err != nil || strings.TrimSpace(doc.BodyJSON) == "" {
		return out
	}
	var in struct {
		ContentMaxBytes int64 `json:"content_max_bytes"`
		EventsMaxBytes  int64 `json:"events_max_bytes_per_job"`
		MaxEventsPerJob int   `json:"max_events_per_job"`
	}
	if json.Unmarshal([]byte(doc.BodyJSON), &in) != nil {
		return out
	}
	if in.ContentMaxBytes > 0 {
		out.ContentMaxBytes = in.ContentMaxBytes
	}
	if in.EventsMaxBytes > 0 {
		out.EventsMaxBytesPerJob = in.EventsMaxBytes
	}
	if in.MaxEventsPerJob > 0 {
		out.MaxEventsPerJob = in.MaxEventsPerJob
	}
	return out
}

// ------------------------------------------------------------------ shared tx helpers

// txReleaseLock releases the exclusive lock held by jobID.
func txReleaseLock(ctx context.Context, tx *store.DomainTx, jobID string) error {
	_, err := tx.JobLockReleaseJob(ctx, jobID)
	return err
}

// txStopLive ends the live session of jobID when one exists.
func txStopLive(ctx context.Context, tx *store.DomainTx, jobID, reason string, now int64) error {
	_, err := tx.JobLiveStop(ctx, reason, now, jobID)
	return err
}

// txExtendLease resets the 30-second idle lease of the exclusive lock held by
// jobID. Only activity of the lock-holding job itself (events, content, live
// frames) calls it; heartbeats never do.
func txExtendLease(ctx context.Context, tx *store.DomainTx, j Job, now int64) error {
	if j.ExclusiveKey == "" {
		return nil
	}
	lease := now + LockIdleLeaseSec
	if _, err := tx.JobLockExtend(ctx, lease, j.ExclusiveKey, j.ID); err != nil {
		return err
	}
	_, err := tx.JobExtendLease(ctx, lease, j.ID)
	return err
}

// txCancelJob cancels jobID with error code code, releases its exclusive lock,
// ends any live session and, when the job actually moved to cancelled, appends
// the job.finished event in the same transaction. actorType names what caused
// the cancellation (owner for a Console cancel, system for a delivery-time
// re-evaluation, an approval decision or a sweep). A job that was already
// cancelled is not published again.
func (s *Service) txCancelJob(ctx context.Context, tx *store.DomainTx, jobID, code string, now int64, actorType string) error {
	prev, found, err := txGetJob(ctx, tx, jobID)
	if err != nil {
		return err
	}
	if _, err := tx.JobMarkCancelled(ctx, code, now, jobID); err != nil {
		return err
	}
	if err := txReleaseLock(ctx, tx, jobID); err != nil {
		return err
	}
	if err := txStopLive(ctx, tx, jobID, "cancelled", now); err != nil {
		return err
	}
	if !found {
		return nil
	}
	next := prev
	next.State, next.ResultState, next.ErrorCode, next.FinishedAt = StateCancelled, ResultCancelled, code, now
	return s.publishJobFinished(ctx, tx, next, prev.State, actorType)
}

// txExpireLeases applies the 30-second idle-lease expiry: the lock is released
// and the job is marked unknown (never auto-retried) with one job.finished
// event per expired job in the same transaction. Late results are still
// accepted as the terminal state. It returns the number of expired jobs.
func (s *Service) txExpireLeases(ctx context.Context, tx *store.DomainTx, now int64) (int, error) {
	ids, err := tx.JobLeaseExpiredIDs(ctx, now)
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		prev, found, gerr := txGetJob(ctx, tx, id)
		if gerr != nil {
			return 0, gerr
		}
		if _, err := tx.JobMarkUnknown(ctx, now, id); err != nil {
			return 0, err
		}
		if err := txReleaseLock(ctx, tx, id); err != nil {
			return 0, err
		}
		if err := txStopLive(ctx, tx, id, "live_gone", now); err != nil {
			return 0, err
		}
		if found {
			next := prev
			next.State, next.ResultState, next.FinishedAt = StateUnknown, ResultUnknown, now
			if perr := s.publishJobFinished(ctx, tx, next, prev.State, "system"); perr != nil {
				return 0, perr
			}
		}
	}
	return len(ids), nil
}

// txRequeueExpiredAcks returns jobs whose ack_within_sec deadline passed to
// queued (eligible for redispatch) and releases their locks. It returns the
// number of requeued jobs.
func txRequeueExpiredAcks(ctx context.Context, tx *store.DomainTx, now int64) (int, error) {
	ids, err := tx.JobExpiredAckIDs(ctx, now)
	if err != nil {
		return 0, err
	}
	for _, id := range ids {
		if err := txReleaseLock(ctx, tx, id); err != nil {
			return 0, err
		}
		if _, err := tx.JobRequeueExpiredAck(ctx, id); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// ------------------------------------------------------------------ hashing helpers

// canonicalJSON returns the RFC 8785 JCS bytes of raw JSON.
func canonicalJSON(raw []byte) ([]byte, error) { return snp.JCSFromJSON(raw) }

// hashCanonical returns "sha256:" + hex(SHA-256(canonical)).
func hashCanonical(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// argsHashOf is the JCS hash of the job arguments.
func argsHashOf(args []byte) (string, error) {
	c, err := canonicalJSON(args)
	if err != nil {
		return "", err
	}
	return hashCanonical(c), nil
}

// requestHashFor binds an approval to the exact execution request: command,
// cwd, env, node_id, the operation arguments and operation_hash, hashed with
// RFC 8785 JCS (plan §1.5 #16). Any change to command/cwd/env/args/node_id or
// the operation hash changes the hash and invalidates the approval.
func requestHashFor(nodeID, opHash string, args []byte) (string, error) {
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return "", snp.ErrJCS
	}
	payload := map[string]any{
		"command":        obj["command"],
		"cwd":            obj["cwd"],
		"env":            obj["env"],
		"node_id":        nodeID,
		"args":           obj,
		"operation_hash": opHash,
	}
	canon, err := snp.JCS(payload)
	if err != nil {
		return "", err
	}
	return hashCanonical(canon), nil
}

// validateArgsObject checks that args is a JSON object within json_max_bytes.
func validateArgsObject(raw json.RawMessage) (json.RawMessage, string, *errors.Error) {
	if len(raw) == 0 {
		return nil, "", jobErr("SV_REQ101", "args is required")
	}
	if int64(len(raw)) > JSONMaxBytes {
		return nil, "", jobErr("SV_REQ501", "args exceeds json_max_bytes")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return nil, "", jobErr("SV_REQ102", "args must be a JSON object")
	}
	// Canonical form keeps stored args deterministic (and makes the approval
	// request_hash independent of key order).
	canon, err := canonicalJSON(trimmed)
	if err != nil {
		return nil, "", jobErr("SV_REQ102", "args cannot be canonicalized as JSON")
	}
	if int64(len(canon)) > JSONMaxBytes {
		return nil, "", jobErr("SV_REQ501", "args exceeds json_max_bytes")
	}
	h, err := argsHashOf(canon)
	if err != nil {
		return nil, "", jobErr("SV_REQ102", "args cannot be hashed")
	}
	return canon, h, nil
}

// argString extracts a string field from the canonical args object.
func argString(args []byte, key string) string {
	var obj map[string]any
	if json.Unmarshal(args, &obj) != nil {
		return ""
	}
	s, _ := obj[key].(string)
	return s
}

// argEnv extracts env entries as map[string]string (null values skipped).
func argEnv(args []byte) map[string]string {
	var obj struct {
		Env map[string]any `json:"env"`
	}
	if json.Unmarshal(args, &obj) != nil || len(obj.Env) == 0 {
		return nil
	}
	out := make(map[string]string, len(obj.Env))
	for k, v := range obj.Env {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}

// argBool reports a boolean argument and whether it was present.
func argBool(args []byte, key string) (bool, bool) {
	var obj map[string]any
	if json.Unmarshal(args, &obj) != nil {
		return false, false
	}
	v, ok := obj[key].(bool)
	return v, ok
}

// contentDirFor returns the on-disk path of the content file for one job.
// Only a validated job id is accepted and the file name is its SHA-256 hex
// digest, so the path contains no caller-controlled characters at all.
func (s *Service) contentDirFor(jobID string) (string, *errors.Error) {
	if !validJobID(jobID) {
		return "", jobErr("NP_TRN106", "job not found")
	}
	return filepath.Join(s.contentDir, sha256Hex([]byte(jobID))+".bin"), nil
}

func validJobID(id string) bool {
	return id != "" && len(id) <= 64 && platform.ValidateID(platform.PrefixJob, id) == nil
}

// contentFilePath is contentDir/<job_id>.bin (job_id validated).
func (s *Service) contentFilePath(jobID string) (string, *errors.Error) {
	if err := os.MkdirAll(s.contentDir, 0o750); err != nil {
		return "", jobErr("SV_SYS902", "content directory unavailable")
	}
	p, e := s.contentDirFor(jobID)
	if e != nil {
		return "", e
	}
	return p, nil
}

// parseNodeRange parses the single SNP v0.2.0 grammar
// `Node-Range: bytes <start>-<end>/<total>` or `bytes */0`.
func parseNodeRange(raw string) (NodeRange, *errors.Error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return NodeRange{}, jobErr("NP_TRN101", "Node-Range header is required")
	}
	if !strings.HasPrefix(v, "bytes ") {
		return NodeRange{}, jobErr("NP_TRN101", "Node-Range must use the grammar bytes <start>-<end>/<total>")
	}
	rest := strings.TrimSpace(strings.TrimPrefix(v, "bytes "))
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash == len(rest)-1 {
		return NodeRange{}, jobErr("NP_TRN101", "Node-Range must use the grammar bytes <start>-<end>/<total>")
	}
	rngPart, totalPart := rest[:slash], rest[slash+1:]
	total, ok := parseUint(totalPart)
	if !ok {
		return NodeRange{}, jobErr("NP_TRN101", "Node-Range total must be a non-negative integer")
	}
	if rngPart == "*" {
		if total != 0 {
			return NodeRange{}, jobErr("NP_TRN101", "Node-Range * is valid only with total 0")
		}
		return NodeRange{Zero: true, Total: 0}, nil
	}
	dash := strings.IndexByte(rngPart, '-')
	if dash <= 0 || dash == len(rngPart)-1 {
		return NodeRange{}, jobErr("NP_TRN101", "Node-Range must use the grammar bytes <start>-<end>/<total>")
	}
	start, ok1 := parseUint(rngPart[:dash])
	end, ok2 := parseUint(rngPart[dash+1:])
	if !ok1 || !ok2 {
		return NodeRange{}, jobErr("NP_TRN101", "Node-Range offsets must be non-negative integers")
	}
	if total == 0 || start > end || end >= total {
		return NodeRange{}, jobErr("NP_TRN101", "Node-Range must satisfy 0 <= start <= end < total")
	}
	return NodeRange{Start: start, End: end, Total: total}, nil
}

// ParseNodeRange exposes the Node-Range grammar parser to the nodev0 entry.
func ParseNodeRange(raw string) (NodeRange, *errors.Error) { return parseNodeRange(raw) }

// TempDir returns the directory for streamed request bodies of /content and
// /live, creating it when needed.
func (s *Service) TempDir() string {
	dir := filepath.Join(s.contentDir, "tmp")
	_ = os.MkdirAll(dir, 0o750)
	return dir
}

// parseUint parses a bounded non-negative decimal integer (fits in int64).
func parseUint(s string) (int64, bool) {
	if s == "" || len(s) > 19 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
