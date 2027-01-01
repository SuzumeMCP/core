package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

var (
	operationRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*){1,15}$`)
	idempotencyKeyRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// resourceForOperation maps an SNP operation to its grant resource: the
// command grant resource for std.shell.exec and the node.operation resource
// for every other operation (the grant pattern is matched against the
// operation name or, for command.run, the command string).
func resourceForOperation(op string) string {
	if op == "std.shell.exec" {
		return "command.run"
	}
	return "node.operation"
}

// approvalKindForOperation names the approvals.kind of an enqueued job.
func approvalKindForOperation(op string) string {
	if op == "std.shell.exec" {
		return "command_run"
	}
	return "node_call"
}

// Enqueue is the only path that creates jobs (plan §1.4 jobs row, §1.5 #12).
// In one call it performs, in this order:
//
//  1. input validation (args JSON object, timeout/ack ranges, fps 1..10 without
//     clamping, $suzume_ref prohibition);
//  2. the input JSON Schema validation of the declared operation;
//  3. idempotency (24 h TTL; same key + same request replays the same job,
//     same key + different request is 409 SV_REQ401; a replay still
//     re-evaluates authorization before anything is returned);
//  4. the single authz.Evaluate() decision (stops, signs, guardrails, grants,
//     operation approval state, operation_hash);
//  5. approval requirement: when the decision is "approve" the job is stored
//     queued together with a pending approvals row whose request_hash binds
//     command/cwd/env/node_id/args/operation_hash — status "pending" is NOT
//     an error;
//  6. insertion of the job row and the idempotency key row in one transaction.
func (s *Service) Enqueue(ctx context.Context, in EnqueueInput) (*EnqueueResult, *errors.Error) {
	principalID := strings.TrimSpace(in.PrincipalID)
	nodeID := strings.TrimSpace(in.NodeID)
	targetID := strings.TrimSpace(in.TargetID)
	op := strings.TrimSpace(in.Operation)
	if principalID == "" || len(principalID) > 128 {
		return nil, jobErr("SV_REQ102", "principal_id is required")
	}
	if nodeID == "" || len(nodeID) > 128 {
		return nil, jobErr("SV_REQ102", "node_id is required")
	}
	if len(targetID) > 128 {
		return nil, jobErr("SV_REQ102", "target_id is too long")
	}
	if !operationRe.MatchString(op) || len(op) > 128 {
		return nil, jobErr("SV_REQ102", "operation must be a 2-to-16 segment dotted operation name")
	}

	timeout := in.TimeoutSec
	if timeout == 0 {
		timeout = 60
	}
	if timeout < MinTimeoutSec || timeout > MaxTimeoutSec {
		return nil, jobErr("SV_REQ102", "timeout_sec must be 1..86400")
	}
	ackWithin := in.AckWithinSec
	if ackWithin == 0 {
		ackWithin = 30
	}
	if ackWithin < MinAckWithinSec || ackWithin > MaxAckWithinSec {
		return nil, jobErr("SV_REQ102", "ack_within_sec must be 1..300")
	}

	argsCanon, argsHash, ae := validateArgsObject(in.Args)
	if ae != nil {
		return nil, ae
	}
	if re := checkSuzumeRefs(argsCanon, op); re != nil {
		return nil, re
	}
	// PR-E5: a Server → Node payload (std.fs.write upload direction) must match
	// the declared args.content descriptor and content_max_bytes before the job
	// exists; Enqueue stages it so /content serves it from the first delivery.
	if in.UploadContent != nil {
		data := *in.UploadContent
		decl := contentDeclOf(string(argsCanon))
		if decl.Direction != "upload" {
			return nil, jobErr("SV_REQ102", "upload content requires args.content.direction=\"upload\"")
		}
		if decl.Size < 0 || decl.Size != int64(len(data)) {
			return nil, jobErr("SV_REQ102", "args.content.size does not match the upload content length")
		}
		if decl.SHA256 == "" || decl.SHA256 != sha256Hex(data) {
			return nil, jobErr("SV_REQ102", "args.content.sha256 does not match the upload content")
		}
		if limits := s.limits(ctx); int64(len(data)) > limits.ContentMaxBytes {
			return nil, jobErr("NP_TRN103", "content exceeds content_max_bytes")
		}
	}

	live := in.Live
	if v, ok := argBool(argsCanon, "live"); ok && v {
		live = true
	}
	if live && op != "std.desktop.screenshot" {
		return nil, jobErr("SV_REQ102", "live is only valid for std.desktop.screenshot")
	}
	fps := 0
	if live {
		fps = DefaultLiveFPS
		if in.FPS != nil {
			fps = *in.FPS
		}
		// fps is validated in 1..10 and never clamped (plan §2.3.6, PR-12).
		if fps < 1 || fps > MaxFPS {
			return nil, jobErr("SV_REQ102", "fps must be an integer in 1..10")
		}
	} else if in.FPS != nil {
		return nil, jobErr("SV_REQ102", "fps is only valid for live jobs")
	}
	maxFrames := 0
	if in.MaxFrames != nil {
		if !live {
			return nil, jobErr("SV_REQ102", "max_frames is only valid for live jobs")
		}
		if *in.MaxFrames < 1 || *in.MaxFrames > 10000000 {
			return nil, jobErr("SV_REQ102", "max_frames must be a positive integer up to 10000000")
		}
		maxFrames = *in.MaxFrames
	}

	// Node must exist and be active; the declared operation supplies the
	// operation_hash, input schema and exclusive lock group.
	node, nerr := s.st.NodeGet(ctx, nodeID)
	if nerr != nil {
		if store.IsKind(nerr, store.KindNotFound) {
			return nil, jobErr("SV_REQ102", "node_id does not exist")
		}
		return nil, jobErr("SV_SYS902", "node lookup failed")
	}
	if node.Status != "active" {
		return nil, jobErr("SV_REQ102", "node is not active")
	}
	opRow, operr := s.st.NodeOperationGet(ctx, nodeID, op)
	if operr != nil && !store.IsKind(operr, store.KindNotFound) {
		return nil, jobErr("SV_SYS902", "operation lookup failed")
	}
	opHash := ""
	inputSchema := ""
	exclusiveGroup := ""
	if operr == nil {
		opHash = opRow.OperationHash
		inputSchema = opRow.InputSchemaJSON
		exclusiveGroup = opRow.ExclusiveGroup
	}
	if live {
		// live:true holds std.desktop.capture for the whole stream.
		exclusiveGroup = "std.desktop.capture"
	}
	if inputSchema != "" {
		if se := validateInputAgainstSchema(inputSchema, argsCanon); se != nil {
			return nil, se
		}
	}

	principal, perr := s.st.GetPrincipal(ctx, principalID)
	if perr != nil {
		if store.IsKind(perr, store.KindNotFound) {
			return nil, jobErr("SV_REQ102", "principal_id does not exist")
		}
		return nil, jobErr("SV_SYS902", "principal lookup failed")
	}

	exclusiveKey := ""
	if exclusiveGroup != "" {
		exclusiveKey = exclusiveGroup + "|" + targetID
	}

	// The single authorization decision (stops, signs, guardrails, grants,
	// declared-operation approval state and operation_hash).
	areq := authz.Request{
		Surface:                authz.SurfaceServer,
		PrincipalID:            principalID,
		PrincipalStatus:        principal.Status,
		NodeID:                 nodeID,
		Operation:              op,
		OperationHash:          opHash,
		CheckOperationApproval: true,
		Command:                argString(argsCanon, "command"),
		CWD:                    argString(argsCanon, "cwd"),
		Env:                    argEnv(argsCanon),
		Resource:               resourceForOperation(op),
	}
	if cwd := argString(argsCanon, "cwd"); cwd != "" {
		areq.Path = cwd
		areq.PathMode = authz.PathModeNative
		if strings.HasPrefix(strings.ToLower(node.Platform), "windows") {
			areq.PathStyle = "windows"
		} else {
			areq.PathStyle = "posix"
		}
	}
	decision := s.authz.Evaluate(ctx, areq)
	if decision.Err != nil && !decision.ApprovalRequired {
		return nil, decision.Err
	}
	if !decision.Allowed && !decision.ApprovalRequired {
		return nil, jobErr("SV_AUT201", "request is not authorized")
	}

	idemKey := strings.TrimSpace(in.IdempotencyKey)
	if idemKey != "" && !idempotencyKeyRe.MatchString(idemKey) {
		return nil, jobErr("SV_REQ102", "idempotency_key must be 1..128 characters of [A-Za-z0-9._:-]")
	}
	endpoint := strings.TrimSpace(in.Endpoint)
	if endpoint == "" {
		endpoint = "jobs:enqueue"
	}
	if len(endpoint) > 128 {
		return nil, jobErr("SV_REQ102", "endpoint is too long")
	}
	reqHash, rherr := idempotencyRequestHash(op, nodeID, targetID, argsHash, live, fps, maxFrames, timeout, ackWithin)
	if rherr != nil {
		return nil, jobErr("SV_REQ102", "request cannot be hashed")
	}
	// The approval binds the exact execution request: command, cwd, env,
	// node_id, the operation arguments and operation_hash (plan §1.5 #16).
	bindingHash, bherr := requestHashFor(nodeID, opHash, argsCanon)
	if bherr != nil {
		return nil, jobErr("SV_REQ102", "request cannot be hashed")
	}

	now := s.nowUnix()
	approvalRequired := decision.ApprovalRequired
	approvalID := ""
	approvalTTL := in.ApprovalTTL
	if approvalTTL <= 0 {
		approvalTTL = s.approvalTTL
	}
	if approvalRequired {
		id, gerr := s.gen.New(platform.PrefixApproval)
		if gerr != nil {
			return nil, jobErr("SV_SYS902", "approval id generation failed")
		}
		approvalID = id
	}
	jobID, gerr := s.gen.New(platform.PrefixJob)
	if gerr != nil {
		return nil, jobErr("SV_SYS902", "job id generation failed")
	}

	kind := strings.TrimSpace(in.ApprovalKind)
	if kind == "" {
		kind = approvalKindForOperation(op)
	}

	var (
		result        *EnqueueResult
		replayHit     bool
		replayJob     Job
		replayApprov  ApprovalInfo
		hasApproval   bool
		stagedCleanup func()
	)
	defer func() {
		// A staged Server → Node payload is only kept when the job row commits;
		// a failed transaction must not leave an orphan content file behind.
		if stagedCleanup != nil {
			stagedCleanup()
		}
	}()
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		// 24 h TTL: expired keys are reusable from now on.
		if idemKey != "" {
			if _, err := tx.JobIdemPrune(ctx, principalID, now); err != nil {
				return err
			}
			var (
				gotEndpoint, gotHash        string
				gotStatus, created, expires int64
			)
			found, err := tx.JobIdemGet(ctx, principalID, idemKey,
				&gotEndpoint, &gotHash, &gotStatus, &created, &expires)
			if err != nil {
				return err
			}
			if found {
				if gotHash != reqHash || expires <= now {
					return jobErr("SV_REQ401", "idempotency_key was already used with a different request")
				}
				// Same key and same request: the response is re-derived from
				// the job row after the authorization re-evaluation above, so
				// a revoked principal or a stop never receives a cached result.
				j, ok, jerr := txJobByIdempotency(ctx, tx, principalID, idemKey)
				if jerr != nil {
					return jerr
				}
				if !ok {
					return jobErr("SV_REQ401", "idempotency_key was already used with a different request")
				}
				replayHit, replayJob = true, j
				if j.ApprovalID != "" {
					if a, ok := s.approvalByID(ctx, j.ApprovalID); ok {
						replayApprov = ApprovalInfo{ID: a.ID, Status: a.Status, RequestHash: a.RequestHash, ExpiresAt: a.ExpiresAt}
						hasApproval = true
					}
				}
				return nil
			}
		}

		if approvalRequired {
			approvalJSON, merr := approvalRequestJSON(op, nodeID, targetID, opHash, argsCanon, bindingHash, live, fps, maxFrames)
			if merr != nil {
				return jobErr("SV_SYS902", "approval request encoding failed")
			}
			if _, err := tx.JobApprovalInsert(ctx, approvalID, principalID, kind, nodeID, op,
				approvalJSON, bindingHash, now, now+approvalTTL); err != nil {
				return err
			}
		}
		job := Job{
			ID: jobID, PrincipalID: principalID, NodeID: nodeID, TargetID: targetID, Operation: op,
			OperationHash: opHash, ArgsJSON: string(argsCanon), ArgsHash: argsHash, TimeoutSec: timeout,
			AckWithinSec: ackWithin, ExclusiveKey: exclusiveKey, ApprovalID: approvalID,
			IdempotencyKey: idemKey, CreatedAt: now,
		}
		if err := txInsertJob(ctx, tx, job, live, fps, maxFrames); err != nil {
			if store.IsKind(err, store.KindConstraint) && idemKey != "" {
				return jobErr("SV_REQ401", "idempotency_key was already used with a different request")
			}
			return err
		}
		if idemKey != "" {
			if _, err := tx.JobIdemInsert(ctx, principalID, idemKey, endpoint, reqHash, 201, now, now+IdempotencyTTLSeconds); err != nil {
				return err
			}
		}
		if in.UploadContent != nil {
			// Stage the Server → Node payload and record it as complete content
			// in the same transaction as the job row (PR-E5).
			data := *in.UploadContent
			cleanup, se := s.stageUploadContent(ctx, tx, jobID, data)
			if se != nil {
				return se
			}
			stagedCleanup = cleanup
			job.ContentTotalBytes = int64(len(data))
			job.ContentReceivedBytes = int64(len(data))
			job.ContentSHA256 = sha256Hex(data)
		}
		status := "queued"
		if approvalRequired {
			status = "pending"
		}
		job.State = StateQueued
		job.FPS = nil
		if live {
			f := fps
			job.FPS = &f
			job.Live = true
		}
		if maxFrames > 0 {
			m := maxFrames
			job.MaxFrames = &m
		}
		res := EnqueueResult{Status: status, Job: job.View()}
		if approvalRequired {
			res.Approval = &ApprovalInfo{ID: approvalID, Status: store.ApprovalPending, RequestHash: bindingHash, ExpiresAt: now + approvalTTL}
		}
		result = &res
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, jobErr("SV_SYS902", "job enqueue failed")
	}
	if replayHit {
		view := replayJob.View()
		status := "replayed"
		if replayJob.ApprovalID != "" {
			if a, ok := s.approvalByID(ctx, replayJob.ApprovalID); ok && a.Status == store.ApprovalPending {
				status = "pending"
			}
		}
		out := &EnqueueResult{Status: status, Job: view}
		if hasApproval {
			out.Approval = &replayApprov
		}
		return out, nil
	}
	stagedCleanup = nil
	return result, nil
}

// idempotencyRequestHash is the JCS hash of the canonical enqueue request.
func idempotencyRequestHash(op, nodeID, targetID, argsHash string, live bool, fps, maxFrames, timeout, ackWithin int) (string, error) {
	payload := map[string]any{
		"operation": op, "node_id": nodeID, "target_id": targetID, "args_hash": argsHash,
		"live": live, "fps": fps, "max_frames": maxFrames, "timeout_sec": timeout, "ack_within_sec": ackWithin,
	}
	canon, err := snp.JCS(payload)
	if err != nil {
		return "", err
	}
	return hashCanonical(canon), nil
}

// approvalRequestJSON renders the canonical request document stored in
// approvals.request_json for the Console.
func approvalRequestJSON(op, nodeID, targetID, opHash string, args []byte, requestHash string, live bool, fps, maxFrames int) (string, error) {
	doc := map[string]any{
		"operation": op, "node_id": nodeID, "target_id": targetID, "operation_hash": opHash,
		"args": json.RawMessage(args), "command": argString(args, "command"), "cwd": argString(args, "cwd"),
		"env": argEnv(args), "live": live, "fps": fps, "max_frames": maxFrames, "request_hash": requestHash,
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// approvalByID reads an approval row through the store read pool.
func (s *Service) approvalByID(ctx context.Context, id string) (store.Approval, bool) {
	if id == "" {
		return store.Approval{}, false
	}
	a, err := s.st.ApprovalGet(ctx, id)
	if err != nil {
		return store.Approval{}, false
	}
	return a, true
}

// validateInputAgainstSchema compiles the declared operation input schema and
// validates args against it. Invalid args are 400 SV_REQ102; the detail never
// echoes the argument values.
func validateInputAgainstSchema(schemaJSON string, args []byte) *errors.Error {
	defs := snp.OfficialSchemaDefs()
	schema, err := snp.CompileSchemaWithDefs([]byte(schemaJSON), defs)
	if err != nil {
		return jobErr("SV_REQ102", "declared input schema is invalid; the operation cannot be executed")
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return jobErr("SV_REQ102", "args is not valid JSON")
	}
	if err := schema.Validate(v); err != nil {
		return jobErr("SV_REQ102", "args does not conform to the operation input schema")
	}
	return nil
}

// checkSuzumeRefs enforces the PR-12 rules for $suzume_ref:
//   - forbidden for command_run (std.shell.exec) and every non-file operation
//     (only std.fs.* may carry a reference; resolution lands in PR-13);
//   - only cas:<sha256> and node://<node_id>/... schemes; http:// and file://
//     are rejected;
//   - nesting depth, direct cycles along a path and total size are bounded.
func checkSuzumeRefs(args []byte, operation string) *errors.Error {
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return jobErr("SV_REQ102", "args is not valid JSON")
	}
	stats := refScan{operation: operation}
	if e := stats.walk(root, 0, map[string]bool{}); e != nil {
		return e
	}
	if stats.found && stats.totalBytes > MaxSuzumeRefBytes {
		return jobErr("SV_REQ102", "$suzume_ref expansion exceeds the total size limit")
	}
	return nil
}

type refScan struct {
	operation  string
	found      bool
	totalBytes int64
}

func (r *refScan) walk(v any, depth int, ancestors map[string]bool) *errors.Error {
	if depth > MaxSuzumeRefDepth {
		return jobErr("SV_REQ102", "args nesting depth exceeds the limit")
	}
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			if k == "$suzume_ref" {
				s, _ := child.(string)
				if e := r.checkRef(s, ancestors); e != nil {
					return e
				}
				continue
			}
			if e := r.walk(child, depth+1, ancestors); e != nil {
				return e
			}
		}
	case []any:
		for _, child := range t {
			if e := r.walk(child, depth+1, ancestors); e != nil {
				return e
			}
		}
	case string:
		if idx := strings.Index(t, "$suzume_ref"); idx >= 0 {
			return r.checkRef(t[idx:], ancestors)
		}
	}
	return nil
}

func (r *refScan) checkRef(ref string, ancestors map[string]bool) *errors.Error {
	r.found = true
	r.totalBytes += int64(len(ref))
	rest := strings.TrimPrefix(ref, "$suzume_ref")
	rest = strings.TrimLeft(rest, ":=")
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return jobErr("SV_REQ102", "$suzume_ref value is empty")
	}
	lower := strings.ToLower(rest)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "file://") {
		return jobErr("SV_REQ102", "$suzume_ref scheme is not allowed (only cas: and node://)")
	}
	if !strings.HasPrefix(rest, "cas:") && !strings.HasPrefix(rest, "node://") {
		return jobErr("SV_REQ102", "$suzume_ref must use the cas: or node:// scheme")
	}
	if ancestors[rest] {
		return jobErr("SV_REQ102", "$suzume_ref cycle detected")
	}
	if !strings.HasPrefix(r.operation, "std.fs.") {
		return jobErr("SV_REQ102", "$suzume_ref is not allowed for this operation")
	}
	ancestors[rest] = true
	return nil
}
