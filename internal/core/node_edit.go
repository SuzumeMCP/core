package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/jobs"
)

// PR-D1/PR-E5: file_edit and append on a Node path follow the SNP v0.2.0
// std.fs.* contract:
//
//	std.fs.stat -> std.fs.read (schema-valid download descriptor) ->
//	Server-side diff/merge -> std.fs.write + if_match (upload descriptor)
//
// The SNP operations.json schema requires args.content.size and
// args.content.sha256 on every std.fs.read download descriptor, so the Server
// first asks the Node for the file's metadata (std.fs.stat) and then requests
// the whole file with {direction:"download", size, sha256, mime_type}. The
// Server-side diff and the if_match precondition check run on the delivered
// bytes, and the resulting std.fs.write carries if_match =
// "sha256:<sha of the bytes it read>" with the edited bytes staged as the
// job's upload content (jobs.EnqueueInput.UploadContent).
//
// The pending continuation is intentionally in-process state: no migration is
// added, and a restart between two stages only drops the continuation
// (nothing is written).

// Node continuation stages and kinds.
const (
	nodeFileStageStat = "stat"
	nodeFileStageRead = "read"

	nodeFileOpEdit   = "edit"
	nodeFileOpAppend = "append"

	// maxNodeFileEditBytes bounds an inline edit (unchanged from PR-D1).
	maxNodeFileEditBytes = 1 << 20
	// maxNodeFileAppendBytes bounds a Server-side append (the whole merged file
	// must fit one content chunk).
	maxNodeFileAppendBytes = jobs.ChunkMaxBytes
)

// pendingNodeFileOp is one pending Server-side continuation of a Node
// file_edit or append.
type pendingNodeFileOp struct {
	PrincipalID string
	NodeID      string
	Kind        string
	Stage       string
	OldString   string
	NewString   string
	Encoding    files.ContentEncoding
	IfMatch     string // normalized lowercase 64-hex SHA-256 ("" = none)
	AppendData  []byte // UTF-8 append payload (kind append)
	Endpoint    string
}

// nodeEditRegistry holds the pending Node file continuations keyed by the
// current stage's job id.
type nodeEditRegistry struct {
	mu      sync.Mutex
	pending map[string]pendingNodeFileOp
}

// maxPendingNodeEdits bounds the registry so an abandoned job (e.g. a denied
// approval) cannot grow it without limit.
const maxPendingNodeEdits = 1024

func (a *App) nodeEditReg() *nodeEditRegistry {
	if a.nodeEdits == nil {
		a.nodeEdits = &nodeEditRegistry{pending: map[string]pendingNodeFileOp{}}
	}
	return a.nodeEdits
}

func (a *App) registerNodeFileEdit(jobID string, pe pendingNodeFileOp) {
	reg := a.nodeEditReg()
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.pending == nil {
		reg.pending = map[string]pendingNodeFileOp{}
	}
	if len(reg.pending) >= maxPendingNodeEdits {
		for k := range reg.pending {
			delete(reg.pending, k)
			if len(reg.pending) < maxPendingNodeEdits {
				break
			}
		}
	}
	reg.pending[jobID] = pe
}

// nodeReadJobTerminal reports whether a job view returned by an idempotent
// replay is already in a terminal state, in which case the result hook can no
// longer fire for it.
func nodeReadJobTerminal(j jobs.JobView) bool {
	if j.ResultState != "" {
		return true
	}
	switch j.State {
	case jobs.StateSucceeded, jobs.StateFailed, jobs.StateCancelled, jobs.StateExpired, jobs.StateUnknown:
		return true
	}
	return false
}

// PendingNodeFileEditCount returns the number of pending Server-side Node file
// continuations held in memory (diagnostics / tests).
func (a *App) PendingNodeFileEditCount() int {
	if a.nodeEdits == nil {
		return 0
	}
	reg := a.nodeEdits
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return len(reg.pending)
}

func (a *App) takeNodeFileEdit(jobID string) (pendingNodeFileOp, bool) {
	if a.nodeEdits == nil {
		return pendingNodeFileOp{}, false
	}
	reg := a.nodeEdits
	reg.mu.Lock()
	defer reg.mu.Unlock()
	pe, ok := reg.pending[jobID]
	if ok {
		delete(reg.pending, jobID)
	}
	return pe, ok
}

// onJobResult is the jobs result hook: it advances a pending Node file_edit /
// append continuation once the current stage's job succeeds, and (PR-E4)
// stores the image of a finished std.desktop.screenshot job.
func (a *App) onJobResult(ctx context.Context, nodeID, jobID, state string) {
	if pe, ok := a.takeNodeFileEdit(jobID); ok && state == jobs.ResultSucceeded {
		var e *errors.Error
		switch pe.Stage {
		case nodeFileStageStat:
			_, e = a.advanceNodeFileOpFromStat(ctx, pe, jobID)
		case nodeFileStageRead:
			if pe.Kind == nodeFileOpAppend {
				_, e = a.applyNodeFileAppend(ctx, pe.PrincipalID, jobID, pe.Endpoint, NodeFileAppendInput{Data: pe.AppendData, IfMatch: pe.IfMatch})
			} else {
				_, e = a.applyNodeFileEdit(ctx, pe.PrincipalID, jobID, pe.Endpoint, NodeFileEditInput{
					OldString: pe.OldString, NewString: pe.NewString, Encoding: string(pe.Encoding), IfMatch: pe.IfMatch,
				})
			}
		}
		if e != nil && a.log != nil {
			a.log.Warn("core: server-side node file continuation failed", "job_id", jobID, "stage", pe.Stage, "code", e.Code, "detail", e.Detail)
		}
	}
	a.saveJobScreenshot(ctx, nodeID, jobID, state)
}

// NodeFileEditInput carries the Server-side diff of a Node file_edit
// (std.fs.read -> Server diff -> std.fs.write + if_match).
type NodeFileEditInput struct {
	OldString string
	NewString string
	Encoding  string
	IfMatch   string
}

// NodeFileAppendInput carries the Server-side merge of a Node file_write
// append (std.fs.read -> merge -> std.fs.write + if_match).
type NodeFileAppendInput struct {
	Data    []byte
	IfMatch string
}

// NodeFileEditPhase is the phase-1 result of file_edit / append on a Node
// path: the std.fs.stat job whose metadata the Server uses to build the
// download read descriptor.
type NodeFileEditPhase struct {
	Status   string             `json:"status"`
	Job      jobs.JobView       `json:"job"`
	Approval *jobs.ApprovalInfo `json:"approval,omitempty"`
	Phase    string             `json:"phase"`
	FollowUp string             `json:"follow_up"`
}

// normalizeNodeDigest parses a SHA-256 digest spelling accepted on a Node
// path: optional "sha256:" prefix, quotes (ETag) or a weak W/ prefix, then
// exactly 64 lowercase hex digits. Anything else (including version-style
// values such as "0" or "*") is rejected.
func normalizeNodeDigest(v string) (string, bool) {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(s, "W/")
	s = strings.Trim(s, "\"")
	s = strings.ToLower(s)
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) != 64 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", false
		}
	}
	return s, true
}

// matchNodeEditIfMatch reports whether a Node-path file_edit if_match names
// the exact content the Node returned. A Node file has no Server-side version
// number, so only the SHA-256 digest (optionally "sha256:"-prefixed or in ETag
// spelling) can match; version-style values such as "0" or "*" never do
// (NG-3).
func matchNodeEditIfMatch(ifMatch, sha string) bool {
	v, ok := normalizeNodeDigest(ifMatch)
	return ok && v == sha
}

// editContentMime picks the MIME type recorded for edited content.
func editContentMime(updated []byte, enc files.ContentEncoding) string {
	switch {
	case enc.IsText():
		return "text/plain; charset=" + enc.IANA()
	case enc == files.EncodingBase64:
		return "application/octet-stream"
	default:
		if utf8.Valid(updated) && !bytes.ContainsRune(updated, 0) {
			return "text/plain; charset=utf-8"
		}
		return "application/octet-stream"
	}
}

// appendContentMime picks the MIME type and charset hint of appended content
// from the merged bytes (encoding detected from the existing file).
func appendContentMime(updated []byte) (mime, charsetHint string) {
	head := updated
	if len(head) > 4096 {
		head = head[:4096]
	}
	if cs := files.DetectCharset(head); cs != files.CharsetUTF8 {
		if enc, ok := files.ContentEncodingOf(cs); ok {
			return "text/plain; charset=" + enc.IANA(), enc.IANA()
		}
	}
	if utf8.Valid(updated) && !bytes.ContainsRune(updated, 0) {
		return "text/plain; charset=utf-8", "utf-8"
	}
	return "application/octet-stream", ""
}

// advanceNodeFileOpFromStat is the continuation after the std.fs.stat result:
// it reads the file's size and SHA-256 from the stat result, enforces the
// caller's if_match against that digest (NP_DAT603 on mismatch) and enqueues
// the std.fs.read job with a schema-valid download content descriptor.
func (a *App) advanceNodeFileOpFromStat(ctx context.Context, pe pendingNodeFileOp, statJobID string) (*jobs.EnqueueResult, *errors.Error) {
	if a.jobs == nil {
		return nil, notWired("jobs service")
	}
	jv, je := a.jobs.Job(ctx, statJobID)
	if je != nil {
		return nil, je
	}
	if jv.PrincipalID != pe.PrincipalID {
		return nil, errors.New("SV_FIL301").WithDetail("job does not exist")
	}
	if jv.Operation != "std.fs.stat" {
		return nil, errors.New("MC_TOL101").WithDetail("job is not a std.fs.stat job")
	}
	if jv.ResultState != jobs.ResultSucceeded {
		return nil, errors.New("SV_REQ402").WithDetail("the std.fs.stat job has not succeeded")
	}
	var st struct {
		Exists bool   `json:"exists"`
		Kind   string `json:"kind"`
		Size   int64  `json:"size"`
		SHA256 string `json:"sha256"`
	}
	if len(jv.Result) == 0 || json.Unmarshal(jv.Result, &st) != nil {
		return nil, errors.New("NP_DAT601").WithDetail("std.fs.stat result is unreadable")
	}
	if !st.Exists || (st.Kind != "" && st.Kind != "file") {
		return nil, errors.New("SV_FIL301").WithDetail("file does not exist")
	}
	sha, ok := normalizeNodeDigest(st.SHA256)
	if !ok {
		return nil, errors.New("NP_DAT601").WithDetail("std.fs.stat did not report a SHA-256 digest")
	}
	if pe.IfMatch != "" && pe.IfMatch != sha {
		return nil, errors.New("NP_DAT603").WithDetail("if_match does not match the current Node file content")
	}
	limit := int64(maxNodeFileEditBytes)
	if pe.Kind == nodeFileOpAppend {
		limit = maxNodeFileAppendBytes
	}
	if st.Size < 0 || st.Size > limit {
		return nil, errors.New("MC_TOL401").WithDetail("file is too large for a Server-side edit/append")
	}
	var statArgs map[string]any
	if err := json.Unmarshal(jv.Args, &statArgs); err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("stat job arguments are unreadable")
	}
	readArgs := map[string]any{}
	for _, k := range []string{"path", "path_mode", "mount"} {
		if v, ok := statArgs[k]; ok {
			readArgs[k] = v
		}
	}
	readArgs["content"] = map[string]any{
		"direction": "download", "size": st.Size,
		"sha256": "sha256:" + sha, "mime_type": "application/octet-stream",
	}
	raw, merr := json.Marshal(readArgs)
	if merr != nil {
		return nil, errors.New("MC_TOL101").WithDetail("arguments cannot be encoded")
	}
	actor := Actor{Type: audit.ActorAI, ID: pe.PrincipalID, PrincipalID: pe.PrincipalID}
	endpoint := pe.Endpoint
	if endpoint == "" {
		endpoint = "mcp:file_edit"
	}
	res, e := a.EnqueueJob(ctx, actor, jobs.EnqueueInput{
		PrincipalID: pe.PrincipalID, NodeID: jv.NodeID, Operation: "std.fs.read", Args: raw,
		IdempotencyKey: "", Endpoint: endpoint, ApprovalKind: "node_call",
	})
	if e != nil {
		return nil, e
	}
	if nodeReadJobTerminal(res.Job) {
		return res, nil
	}
	pe.Stage = nodeFileStageRead
	a.registerNodeFileEdit(res.Job.ID, pe)
	return res, nil
}

// ApplyNodeFileEdit is phase 2 of a Node file_edit: it applies the diff to
// the content the Node delivered for readJobID and enqueues std.fs.write with
// if_mode=if_match and if_match set to "sha256:<SHA-256 of the read bytes>".
// The edited bytes are staged as the write job's upload content. It is called
// automatically by the jobs result hook; it can also be called directly
// (tests, Console tooling).
func (a *App) ApplyNodeFileEdit(ctx context.Context, principalID, readJobID string, in NodeFileEditInput) (*jobs.EnqueueResult, *errors.Error) {
	return a.applyNodeFileEdit(ctx, principalID, readJobID, "mcp:file_edit", in)
}

// ApplyNodeFileAppend is phase 2 of a Node file_write append: it merges the
// append payload into the content the Node delivered for readJobID (keeping
// the existing charset and newline style) and enqueues std.fs.write with
// if_mode=if_match and the merged bytes as the upload content.
func (a *App) ApplyNodeFileAppend(ctx context.Context, principalID, readJobID string, in NodeFileAppendInput) (*jobs.EnqueueResult, *errors.Error) {
	return a.applyNodeFileAppend(ctx, principalID, readJobID, "mcp:file_write", in)
}

// loadNodeReadContent performs the shared validation of the Server-side
// edit/append continuation and returns the read job plus its complete content.
func (a *App) loadNodeReadContent(ctx context.Context, principalID, readJobID string, ifMatch string) (*jobs.JobView, []byte, string, *errors.Error) {
	if a.jobs == nil {
		return nil, nil, "", notWired("jobs service")
	}
	jv, je := a.jobs.Job(ctx, readJobID)
	if je != nil {
		return nil, nil, "", je
	}
	if jv.PrincipalID != principalID {
		return nil, nil, "", errors.New("SV_FIL301").WithDetail("job does not exist")
	}
	if jv.Operation != "std.fs.read" {
		return nil, nil, "", errors.New("MC_TOL101").WithDetail("job is not a std.fs.read job")
	}
	if jv.ResultState != jobs.ResultSucceeded {
		return nil, nil, "", errors.New("SV_REQ402").WithDetail("the std.fs.read job has not succeeded")
	}
	data, ce := a.jobs.ReceivedContent(ctx, readJobID)
	if ce != nil {
		return nil, nil, "", ce
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	if im := strings.TrimSpace(ifMatch); im != "" && !matchNodeEditIfMatch(im, sha) {
		return nil, nil, "", errors.New("NP_DAT603").WithDetail("if_match does not match the content the Node returned")
	}
	return jv, data, sha, nil
}

// nodeReadArgsPathRef extracts the std.fs.* path_ref fields from a read job's
// args and, for posix paths, rebuilds the canonical virtual path.
func nodeReadArgsPathRef(nodeID string, rawArgs json.RawMessage) (pathRef map[string]any, virtualPath string, err *errors.Error) {
	var args map[string]any
	if len(rawArgs) == 0 || json.Unmarshal(rawArgs, &args) != nil {
		return nil, "", errors.New("SV_SYS902").WithDetail("read job arguments are unreadable")
	}
	pathRef = map[string]any{}
	for _, k := range []string{"path", "path_mode", "mount"} {
		if v, ok := args[k]; ok {
			pathRef[k] = v
		}
	}
	mode, _ := pathRef["path_mode"].(string)
	mount, _ := pathRef["mount"].(string)
	p, _ := pathRef["path"].(string)
	if mode == "" || mode == "posix" {
		if mount != "" && p != "" {
			virtualPath = "/nodes/" + nodeID + strings.TrimRight(mount, "/") + p
		}
	}
	return pathRef, virtualPath, nil
}

// checkNodeEditedMountMime enforces node_mounts.allowed_mime on the MIME type
// of the bytes the Server is about to write back (SV_FIL104 on rejection).
func (a *App) checkNodeEditedMountMime(ctx context.Context, virtualPath, mime string) *errors.Error {
	if virtualPath == "" || a.files == nil || mime == "" {
		return nil
	}
	res, me := a.files.ResolveMount(ctx, virtualPath)
	if me != nil {
		return me
	}
	return files.CheckMountMime(res, mime)
}

// enqueueNodeWriteJob submits the std.fs.write job with the Server → Node
// payload staged as the job's upload content.
func (a *App) enqueueNodeWriteJob(ctx context.Context, principalID, nodeID, endpoint string, opArgs map[string]any, updated []byte) (*jobs.EnqueueResult, *errors.Error) {
	raw, merr := json.Marshal(opArgs)
	if merr != nil {
		return nil, errors.New("MC_TOL101").WithDetail("arguments cannot be encoded")
	}
	actor := Actor{Type: audit.ActorAI, ID: principalID, PrincipalID: principalID}
	if endpoint == "" {
		endpoint = "mcp:file_edit"
	}
	// The continuation runs at most once (the result hook takes the pending
	// op out of the registry first), so no idempotency key is used here: the
	// caller's key already belongs to the phase-1 job and reusing it would
	// collide with a different request hash (NG-1).
	return a.EnqueueJob(ctx, actor, jobs.EnqueueInput{
		PrincipalID: principalID, NodeID: nodeID, Operation: "std.fs.write", Args: raw,
		IdempotencyKey: "", Endpoint: endpoint, ApprovalKind: "node_call",
		UploadContent: &updated,
	})
}

func (a *App) applyNodeFileEdit(ctx context.Context, principalID, readJobID, endpoint string, in NodeFileEditInput) (*jobs.EnqueueResult, *errors.Error) {
	if in.OldString == "" {
		return nil, errors.New("MC_TOL101").WithDetail("old_string must not be empty")
	}
	enc, ee := files.ParseContentEncoding(in.Encoding)
	if ee != nil {
		return nil, ee
	}
	jv, data, sha, le := a.loadNodeReadContent(ctx, principalID, readJobID, in.IfMatch)
	if le != nil {
		return nil, le
	}
	if len(data) > maxNodeFileEditBytes {
		return nil, errors.New("MC_TOL401").WithDetail("file is too large for an inline edit")
	}
	updated, ae := applyFileEdit(data, in.OldString, in.NewString, enc)
	if ae != nil {
		return nil, ae
	}
	mime := editContentMime(updated, enc)
	pathRef, vpath, rerr := nodeReadArgsPathRef(jv.NodeID, jv.Args)
	if rerr != nil {
		return nil, rerr
	}
	if me := a.checkNodeEditedMountMime(ctx, vpath, mime); me != nil {
		return nil, me
	}
	newSum := sha256.Sum256(updated)
	opArgs := pathRef
	opArgs["if_mode"] = "if_match"
	opArgs["if_match"] = "sha256:" + sha
	opArgs["content"] = map[string]any{
		"direction": "upload", "size": len(updated),
		"sha256": "sha256:" + hex.EncodeToString(newSum[:]), "mime_type": mime,
	}
	if enc.IsText() {
		opArgs["charset_hint"] = enc.IANA()
	}
	return a.enqueueNodeWriteJob(ctx, jv.PrincipalID, jv.NodeID, endpoint, opArgs, updated)
}

func (a *App) applyNodeFileAppend(ctx context.Context, principalID, readJobID, endpoint string, in NodeFileAppendInput) (*jobs.EnqueueResult, *errors.Error) {
	jv, data, sha, le := a.loadNodeReadContent(ctx, principalID, readJobID, in.IfMatch)
	if le != nil {
		return nil, le
	}
	if int64(len(data))+int64(len(in.Data)) > maxNodeFileAppendBytes {
		return nil, errors.New("MC_TOL401").WithDetail("file is too large for a Server-side append")
	}
	chunk := files.AppendChunkForExisting(data, in.Data)
	updated := make([]byte, 0, len(data)+len(chunk))
	updated = append(updated, data...)
	updated = append(updated, chunk...)
	mime, charsetHint := appendContentMime(updated)
	pathRef, vpath, rerr := nodeReadArgsPathRef(jv.NodeID, jv.Args)
	if rerr != nil {
		return nil, rerr
	}
	if me := a.checkNodeEditedMountMime(ctx, vpath, mime); me != nil {
		return nil, me
	}
	newSum := sha256.Sum256(updated)
	opArgs := pathRef
	opArgs["if_mode"] = "if_match"
	opArgs["if_match"] = "sha256:" + sha
	opArgs["content"] = map[string]any{
		"direction": "upload", "size": len(updated),
		"sha256": "sha256:" + hex.EncodeToString(newSum[:]), "mime_type": mime,
	}
	if charsetHint != "" {
		opArgs["charset_hint"] = charsetHint
	}
	return a.enqueueNodeWriteJob(ctx, jv.PrincipalID, jv.NodeID, endpoint, opArgs, updated)
}

// applyFileEdit applies one exact replacement to the raw bytes of a file
// under the requested content encoding. The default encoding keeps the legacy
// inline edit (UTF-8 text without NUL bytes, exactly one occurrence, else
// MC_TOL401). Text encodings are strictly decoded and re-encoded (NP_ENC402 on
// failure). base64 treats old_string and new_string as base64-encoded raw
// byte sequences and replaces them directly in the bytes.
func applyFileEdit(data []byte, oldStr, newStr string, enc files.ContentEncoding) ([]byte, *errors.Error) {
	switch enc {
	case files.EncodingDefault:
		if !utf8.Valid(data) || bytes.ContainsRune(data, 0) {
			return nil, errors.New("MC_TOL401").WithDetail("binary files cannot be edited inline")
		}
		if strings.Count(string(data), oldStr) != 1 {
			return nil, errors.New("MC_TOL401").WithDetail("old_string must match exactly one occurrence")
		}
		return []byte(strings.Replace(string(data), oldStr, newStr, 1)), nil
	case files.EncodingBase64:
		oldB, oe := files.DecodeBase64Content(oldStr)
		if oe != nil {
			return nil, oe
		}
		newB, ne := files.DecodeBase64Content(newStr)
		if ne != nil {
			return nil, ne
		}
		if len(oldB) == 0 {
			return nil, errors.New("MC_TOL101").WithDetail("old_string must not be empty")
		}
		if bytes.Count(data, oldB) != 1 {
			return nil, errors.New("MC_TOL401").WithDetail("old_string must match exactly one occurrence")
		}
		idx := bytes.Index(data, oldB)
		out := make([]byte, 0, len(data)-len(oldB)+len(newB))
		out = append(out, data[:idx]...)
		out = append(out, newB...)
		out = append(out, data[idx+len(oldB):]...)
		return out, nil
	default:
		text, de := files.DecodeContentToText(data, enc)
		if de != nil {
			return nil, de
		}
		if strings.Count(string(text), oldStr) != 1 {
			return nil, errors.New("MC_TOL401").WithDetail("old_string must match exactly one occurrence")
		}
		out, ee := files.EncodeContentFromText([]byte(strings.Replace(string(text), oldStr, newStr, 1)), enc)
		if ee != nil {
			return nil, ee
		}
		return out, nil
	}
}
