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

// PR-D1: file_edit on a Node path follows the spec sequence
//
//	std.fs.read -> Server-side diff -> std.fs.write + if_match
//
// Phase 1 (the MCP file_edit call) enqueues a std.fs.read job with a download
// content descriptor and records the pending edit in memory, keyed by that
// read job id. When the Node posts the result
// (POST /node/v0/jobs/{id}/result, state succeeded) the jobs service calls
// the result hook installed here; the Server then reads the delivered
// content, applies the diff and enqueues std.fs.write with
// if_mode=if_match and if_match = the SHA-256 of the bytes it read.
//
// The pending edit is intentionally in-process state: PR-D1 adds no
// migration, and a restart between the two phases only drops the
// continuation (nothing is written). The Node write content staging itself is
// PR-E5 (std.fs.write upload path).

// nodeFileEdit is one pending Server-side continuation of file_edit.
type nodeFileEdit struct {
	PrincipalID string
	NodeID      string
	OldString   string
	NewString   string
	Encoding    files.ContentEncoding
	IfMatch     string
}

// nodeEditRegistry holds the pending Node file_edit continuations.
type nodeEditRegistry struct {
	mu      sync.Mutex
	pending map[string]nodeFileEdit
}

// maxPendingNodeEdits bounds the registry so an abandoned read (e.g. a denied
// approval) cannot grow it without limit.
const maxPendingNodeEdits = 1024

func (a *App) nodeEditReg() *nodeEditRegistry {
	if a.nodeEdits == nil {
		a.nodeEdits = &nodeEditRegistry{pending: map[string]nodeFileEdit{}}
	}
	return a.nodeEdits
}

func (a *App) registerNodeFileEdit(readJobID string, pe nodeFileEdit) {
	reg := a.nodeEditReg()
	reg.mu.Lock()
	defer reg.mu.Unlock()
	if reg.pending == nil {
		reg.pending = map[string]nodeFileEdit{}
	}
	if len(reg.pending) >= maxPendingNodeEdits {
		// Drop arbitrary entries first; the oldest continuations are the
		// least likely to still be delivered.
		for k := range reg.pending {
			delete(reg.pending, k)
			if len(reg.pending) < maxPendingNodeEdits {
				break
			}
		}
	}
	reg.pending[readJobID] = pe
}

// nodeReadJobTerminal reports whether a std.fs.read job view returned by an
// idempotent replay is already in a terminal state, in which case the result
// hook can no longer fire for it.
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

// PendingNodeFileEditCount returns the number of pending Server-side Node
// file_edit continuations held in memory (diagnostics / tests).
func (a *App) PendingNodeFileEditCount() int {
	if a.nodeEdits == nil {
		return 0
	}
	reg := a.nodeEdits
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return len(reg.pending)
}

func (a *App) takeNodeFileEdit(readJobID string) (nodeFileEdit, bool) {
	if a.nodeEdits == nil {
		return nodeFileEdit{}, false
	}
	reg := a.nodeEdits
	reg.mu.Lock()
	defer reg.mu.Unlock()
	pe, ok := reg.pending[readJobID]
	if ok {
		delete(reg.pending, readJobID)
	}
	return pe, ok
}

// onJobResult is the jobs result hook: it resumes a pending Node file_edit
// once the std.fs.read job the edit enqueued succeeds, and (PR-E4) stores the
// image of a finished std.desktop.screenshot job through files.SaveScreenshot.
func (a *App) onJobResult(ctx context.Context, nodeID, jobID, state string) {
	if pe, ok := a.takeNodeFileEdit(jobID); ok {
		if state == jobs.ResultSucceeded {
			if _, e := a.ApplyNodeFileEdit(ctx, pe.PrincipalID, jobID, NodeFileEditInput{
				OldString: pe.OldString, NewString: pe.NewString, Encoding: string(pe.Encoding),
				IfMatch: pe.IfMatch,
			}); e != nil && a.log != nil {
				a.log.Warn("core: server-side file_edit continuation failed", "job_id", jobID, "code", e.Code)
			}
		}
	}
	a.saveJobScreenshot(ctx, nodeID, jobID, state)
}

// NodeFileEditInput carries the Server-side diff of a Node file_edit
// (phase 2: std.fs.read -> Server diff -> std.fs.write + if_match).
type NodeFileEditInput struct {
	OldString string
	NewString string
	Encoding  string
	IfMatch   string
}

// NodeFileEditPhase is the phase-1 result of file_edit on a Node path: the
// std.fs.read job whose content the Server will edit and write back.
type NodeFileEditPhase struct {
	Status   string             `json:"status"`
	Job      jobs.JobView       `json:"job"`
	Approval *jobs.ApprovalInfo `json:"approval,omitempty"`
	Phase    string             `json:"phase"`
	FollowUp string             `json:"follow_up"`
}

// ApplyNodeFileEdit is phase 2 of a Node file_edit: it applies the diff to
// the content the Node delivered for readJobID and enqueues std.fs.write with
// if_mode=if_match and if_match set to the SHA-256 of the read bytes. It is
// called automatically by the jobs result hook; it can also be called
// directly (tests, Console tooling).
func (a *App) ApplyNodeFileEdit(ctx context.Context, principalID, readJobID string, in NodeFileEditInput) (*jobs.EnqueueResult, *errors.Error) {
	if a.jobs == nil {
		return nil, notWired("jobs service")
	}
	if in.OldString == "" {
		return nil, errors.New("MC_TOL101").WithDetail("old_string must not be empty")
	}
	enc, ee := files.ParseContentEncoding(in.Encoding)
	if ee != nil {
		return nil, ee
	}
	jv, je := a.jobs.Job(ctx, readJobID)
	if je != nil {
		return nil, je
	}
	if jv.PrincipalID != principalID {
		return nil, errors.New("SV_FIL301").WithDetail("job does not exist")
	}
	if jv.Operation != "std.fs.read" {
		return nil, errors.New("MC_TOL101").WithDetail("job is not a std.fs.read job")
	}
	if jv.ResultState != jobs.ResultSucceeded {
		return nil, errors.New("SV_REQ402").WithDetail("the std.fs.read job has not succeeded")
	}
	data, ce := a.jobs.ReceivedContent(ctx, readJobID)
	if ce != nil {
		return nil, ce
	}
	if len(data) > 1<<20 {
		return nil, errors.New("MC_TOL401").WithDetail("file is too large for an inline edit")
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	if im := strings.TrimSpace(in.IfMatch); im != "" && !matchNodeEditIfMatch(im, sha) {
		return nil, errors.New("SV_FIL402").WithDetail("if_match does not match the content the Node returned")
	}
	updated, ae := applyFileEdit(data, in.OldString, in.NewString, enc)
	if ae != nil {
		return nil, ae
	}
	newSum := sha256.Sum256(updated)
	mime := editContentMime(updated, enc)
	var readArgs map[string]any
	if err := json.Unmarshal(jv.Args, &readArgs); err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("read job arguments are unreadable")
	}
	opArgs := map[string]any{}
	for _, k := range []string{"path", "path_mode", "mount"} {
		if v, ok := readArgs[k]; ok {
			opArgs[k] = v
		}
	}
	opArgs["if_mode"] = "if_match"
	opArgs["if_match"] = sha
	opArgs["content"] = map[string]any{
		"direction": "upload", "size": len(updated),
		"sha256": hex.EncodeToString(newSum[:]), "mime_type": mime,
	}
	if enc.IsText() {
		opArgs["charset_hint"] = enc.IANA()
	}
	raw, merr := json.Marshal(opArgs)
	if merr != nil {
		return nil, errors.New("MC_TOL101").WithDetail("arguments cannot be encoded")
	}
	actor := Actor{Type: audit.ActorAI, ID: principalID, PrincipalID: principalID}
	// The phase-2 std.fs.write runs at most once (the result hook takes the
	// pending edit out of the registry before applying it), so it is enqueued
	// without an idempotency key. Reusing the caller's key here would collide
	// with the phase-1 std.fs.read job of the same key: the request hash
	// covers the operation, so the write would fail with SV_REQ401
	// IDEMPOTENCY_CONFLICT and the edit would be lost (NG-1).
	return a.EnqueueJob(ctx, actor, jobs.EnqueueInput{
		PrincipalID: principalID, NodeID: jv.NodeID, Operation: "std.fs.write", Args: raw,
		IdempotencyKey: "", Endpoint: "mcp:file_edit", ApprovalKind: "node_call",
	})
}

// matchNodeEditIfMatch reports whether a Node-path file_edit if_match names
// the exact content the Node returned. A Node file has no Server-side version
// number, so only the SHA-256 digest or its ETag spellings (quoted, optionally
// weak W/"...") can match; version-style values such as "0" or "*" never do
// (NG-3: files.MatchIfMatch(im, sha, 0) used to accept "0" unconditionally).
func matchNodeEditIfMatch(ifMatch, sha string) bool {
	v := strings.TrimSpace(ifMatch)
	v = strings.TrimPrefix(v, "W/")
	v = strings.Trim(v, "\"")
	return v == sha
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
