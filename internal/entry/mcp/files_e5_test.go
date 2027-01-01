package mcpentry

import (
	"net/http"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/principals"
	"github.com/SuzumeMCP/server/internal/store"
)

// TestE5NodeFileWriteStagesStdFsWriteJob covers PR-E5 requirement 1: a write
// to /nodes/<node_id>/... is enqueued as a std.fs.write job with the
// operations.json schema spelling ("sha256:<hex>" for if_match and
// content.sha256), if_mode=if_match when if_match is given, and the payload
// staged as the job's /content upload for the Node.
func TestE5NodeFileWriteStagesStdFsWriteJob(t *testing.T) {
	e := newMCPEnv(t)
	ctx := e.ctx
	digest := e5SHA([]byte("previous content"))
	payload := []byte("hello world\n")

	// if_match as a bare SHA-256 hex digest: canonicalized to "sha256:<hex>".
	rec, env := e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/out.txt", "content": string(payload), "if_match": digest,
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("node file_write: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Status string `json:"status"`
		Job    struct {
			ID        string `json:"id"`
			Operation string `json:"operation"`
			State     string `json:"state"`
		} `json:"job"`
	}
	parseToolJSON(t, env, &out)
	if out.Status != "queued" || out.Job.Operation != "std.fs.write" || out.Job.State != "queued" {
		t.Fatalf("node file_write result = %+v", out)
	}
	job, _ := e.core.GetJob(ctx, out.Job.ID)
	args := e5JobArgs(t, job.Args)
	if args["if_mode"] != "if_match" || args["if_match"] != "sha256:"+digest {
		t.Fatalf("write args if_match = %v / %v, want if_mode=if_match and sha256:<digest>", args["if_mode"], args["if_match"])
	}
	if args["mount"] != "/docs" || args["path"] != "/out.txt" || args["path_mode"] != "posix" {
		t.Fatalf("write args path_ref = %v", args)
	}
	wc, _ := args["content"].(map[string]any)
	if wc["direction"] != "upload" || wc["size"] != float64(len(payload)) ||
		wc["sha256"] != "sha256:"+e5SHA(payload) || wc["mime_type"] != "application/octet-stream" {
		t.Fatalf("write args content descriptor = %v", args["content"])
	}
	// The payload is staged as the job's /content upload.
	sl, ce := e.jobs.ContentGet(ctx, "node_n1", job.ID, nil)
	if ce != nil || string(sl.Data) != string(payload) {
		t.Fatalf("staged content = %q (%v), want %q", string(sl.Data), ce, payload)
	}
	cs, he := e.jobs.ContentHead(ctx, "node_n1", job.ID)
	if he != nil || !cs.Complete || cs.Direction != "upload" || cs.Total != int64(len(payload)) || cs.Received != int64(len(payload)) || cs.DeclaredSHA != e5SHA(payload) {
		t.Fatalf("staged content HEAD = %+v (%v)", cs, he)
	}

	// "sha256:"-prefixed if_match is accepted and stays canonical.
	rec, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/out2.txt", "content": "x", "if_match": "sha256:" + digest,
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("prefixed if_match write: %d %s", rec.Code, rec.Body.String())
	}
	parseToolJSON(t, env, &out)
	j2, _ := e.core.GetJob(ctx, out.Job.ID)
	if a := e5JobArgs(t, j2.Args); a["if_match"] != "sha256:"+digest || a["if_mode"] != "if_match" {
		t.Fatalf("prefixed if_match args = %v / %v", a["if_mode"], a["if_match"])
	}

	// mode=create maps to if_mode=create_only and carries no if_match.
	rec, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/c/new.txt", "content": "new", "mode": "create",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("create write: %d %s", rec.Code, rec.Body.String())
	}
	parseToolJSON(t, env, &out)
	j3, _ := e.core.GetJob(ctx, out.Job.ID)
	a3 := e5JobArgs(t, j3.Args)
	if a3["if_mode"] != "create_only" {
		t.Fatalf("create write if_mode = %v, want create_only", a3["if_mode"])
	}
	if _, has := a3["if_match"]; has {
		t.Fatalf("create write must not carry if_match: %v", a3)
	}
	// mode=overwrite maps to if_mode=overwrite.
	rec, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/c/over.txt", "content": "over",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("overwrite write: %d %s", rec.Code, rec.Body.String())
	}
	parseToolJSON(t, env, &out)
	j4, _ := e.core.GetJob(ctx, out.Job.ID)
	if a := e5JobArgs(t, j4.Args); a["if_mode"] != "overwrite" {
		t.Fatalf("overwrite write if_mode = %v, want overwrite", a["if_mode"])
	}

	// A zero-byte write declares size 0 with the SHA-256 of empty bytes and
	// stages an empty payload (HEAD complete, GET /content returns 0 bytes).
	rec, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/empty.txt", "content": "", "mode": "create",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("empty write: %d %s", rec.Code, rec.Body.String())
	}
	parseToolJSON(t, env, &out)
	j5, _ := e.core.GetJob(ctx, out.Job.ID)
	a5 := e5JobArgs(t, j5.Args)
	wc5, _ := a5["content"].(map[string]any)
	if wc5["size"] != float64(0) || wc5["sha256"] != "sha256:"+e5SHA(nil) {
		t.Fatalf("empty write content descriptor = %v", a5["content"])
	}
	if sl, ce := e.jobs.ContentGet(ctx, "node_n1", j5.ID, nil); ce != nil || len(sl.Data) != 0 {
		t.Fatalf("empty staged content = %q (%v), want 0 bytes", string(sl.Data), ce)
	}
	if cs, he := e.jobs.ContentHead(ctx, "node_n1", j5.ID); he != nil || !cs.Complete || cs.Total != 0 || cs.Received != 0 {
		t.Fatalf("empty staged content HEAD = %+v (%v)", cs, he)
	}
}

// TestE5NodeFileWriteIfMatchZeroRejected covers "if_match: \"0\" must not be
// an unconditional match": Node writes refuse version-style and wildcard
// if_match values synchronously with NP_DAT603 (MCP result.isError: true) and
// enqueue no job.
func TestE5NodeFileWriteIfMatchZeroRejected(t *testing.T) {
	e := newMCPEnv(t)
	for _, im := range []string{"0", "1", "*", "not-a-sha", strings.Repeat("z", 64)} {
		_, env := e.modernCall("ai_1", "file_write", map[string]any{
			"path": "/nodes/node_n1/docs/out.txt", "content": "x", "if_match": im,
		}, nil)
		if code := toolErrorCode(t, env); code != "NP_DAT603" {
			t.Fatalf("file_write if_match %q = %s, want NP_DAT603", im, code)
		}
	}
	if got := e5CountJobs(t, e, "std.fs.write"); got != 0 {
		t.Fatalf("std.fs.write jobs enqueued for invalid if_match = %d, want 0", got)
	}
	if e.core.PendingNodeFileEditCount() != 0 {
		t.Fatalf("pending node edits = %d, want 0", e.core.PendingNodeFileEditCount())
	}
}

// TestE5NodeFileWriteNodeDat603Surfaces covers the Node-reported NP_DAT603: a
// std.fs.write job that fails with the Node's DAT603 (if_match mismatch on the
// Node) keeps error_code NP_DAT603 and job_get returns it to the MCP caller.
func TestE5NodeFileWriteNodeDat603Surfaces(t *testing.T) {
	e := newMCPEnv(t)
	ctx := e.ctx
	digest := e5SHA([]byte("expected previous"))
	rec, env := e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/out.txt", "content": "new", "if_match": digest,
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("node file_write: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Job struct {
			ID string `json:"id"`
		} `json:"job"`
	}
	parseToolJSON(t, env, &out)
	e5DeliverAck(t, e, out.Job.ID)
	// The Node reports the raw DAT603 code in the failed result.
	if re := e.jobs.Result(ctx, "node_n1", out.Job.ID, []byte(`{"state":"failed","error":{"code":"DAT603","message":"if_match mismatch"}}`)); re != nil {
		t.Fatalf("Result: %v", re)
	}
	j, _ := e.core.GetJob(ctx, out.Job.ID)
	if j.State != jobs.StateFailed || j.ResultState != jobs.ResultFailed || j.ErrorCode != "NP_DAT603" {
		t.Fatalf("job after DAT603 result = state=%q result_state=%q error_code=%q, want failed/failed/NP_DAT603", j.State, j.ResultState, j.ErrorCode)
	}
	// MCP job_get returns the NP_DAT603 error_code to the caller.
	rec, genv := e.modernCall("ai_1", "job_get", map[string]any{"job_id": out.Job.ID}, nil)
	if rec.Code != http.StatusOK || genv.Error != nil {
		t.Fatalf("job_get: %d %s", rec.Code, rec.Body.String())
	}
	var view struct {
		State     string `json:"state"`
		ErrorCode string `json:"error_code"`
	}
	parseToolJSON(t, genv, &view)
	if view.State != "failed" || view.ErrorCode != "NP_DAT603" {
		t.Fatalf("job_get = %+v, want state=failed error_code=NP_DAT603", view)
	}
	// The already-normalized form is accepted identically.
	rec, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/out.txt", "content": "new", "if_match": digest,
	}, nil)
	parseToolJSON(t, env, &out)
	e5DeliverAck(t, e, out.Job.ID)
	if re := e.jobs.Result(ctx, "node_n1", out.Job.ID, []byte(`{"state":"failed","error":{"code":"NP_DAT603"}}`)); re != nil {
		t.Fatalf("Result prefixed: %v", re)
	}
	if j, _ := e.core.GetJob(ctx, out.Job.ID); j.ErrorCode != "NP_DAT603" {
		t.Fatalf("job after NP_DAT603 result error_code = %q, want NP_DAT603", j.ErrorCode)
	}
}

// TestE5NodeFileAppendReadMergeWrite covers Node file_write mode=append: the
// SNP std.fs.write has no append, so the Server reads the file (stat -> read),
// merges the content keeping the detected charset and enqueues std.fs.write
// with if_match = the SHA-256 it read and the merged bytes staged.
func TestE5NodeFileAppendReadMergeWrite(t *testing.T) {
	e := newMCPEnv(t)
	ctx := e.ctx
	original, ee := files.EncodeContentFromText([]byte("あ\n"), files.EncodingCP932)
	if ee != nil {
		t.Fatalf("encode cp932: %v", ee)
	}
	rec, env := e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/note.txt", "content": "い\n", "mode": "append",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("node append: %d %s", rec.Code, rec.Body.String())
	}
	var phase nodeEditPhaseResp
	parseToolJSON(t, env, &phase)
	if phase.Phase != "stat" || phase.Job.Operation != "std.fs.stat" || phase.Job.State != "queued" {
		t.Fatalf("append phase 1 = %+v", phase)
	}
	if e.core.PendingNodeFileEditCount() != 1 {
		t.Fatalf("pending node edits = %d, want 1", e.core.PendingNodeFileEditCount())
	}
	e5CompleteStat(t, e, phase.Job.ID, original)
	readJob := e5FindJob(t, e, "std.fs.read")
	if readJob == nil || readJob.State != "queued" {
		t.Fatalf("no queued std.fs.read job after append stat: %+v", readJob)
	}
	rargs := e5JobArgs(t, readJob.Args)
	rc, _ := rargs["content"].(map[string]any)
	if rc["direction"] != "download" || rc["size"] != float64(len(original)) || rc["sha256"] != "sha256:"+e5SHA(original) {
		t.Fatalf("append read descriptor = %v", rargs["content"])
	}
	e5CompleteRead(t, e, readJob.ID, original)

	writeJob := e5FindJob(t, e, "std.fs.write")
	if writeJob == nil || writeJob.State != "queued" {
		t.Fatalf("no std.fs.write job after append read: %+v", writeJob)
	}
	wargs := e5JobArgs(t, writeJob.Args)
	if wargs["if_mode"] != "if_match" || wargs["if_match"] != "sha256:"+e5SHA(original) {
		t.Fatalf("append write if_match = %v / %v", wargs["if_mode"], wargs["if_match"])
	}
	chunk, _ := files.EncodeContentFromText([]byte("い\n"), files.EncodingCP932)
	want := append(append([]byte(nil), original...), chunk...)
	wc, _ := wargs["content"].(map[string]any)
	if wc["direction"] != "upload" || wc["size"] != float64(len(want)) || wc["sha256"] != "sha256:"+e5SHA(want) ||
		wc["mime_type"] != "text/plain; charset=cp932" || wargs["charset_hint"] != "cp932" {
		t.Fatalf("append write args content = %v charset_hint=%v", wargs["content"], wargs["charset_hint"])
	}
	sl, ce := e.jobs.ContentGet(ctx, "node_n1", writeJob.ID, nil)
	if ce != nil || string(sl.Data) != string(want) {
		t.Fatalf("staged append content = %q (%v), want %q", string(sl.Data), ce, want)
	}
	if e.core.PendingNodeFileEditCount() != 0 {
		t.Fatalf("pending node edits after append = %d, want 0", e.core.PendingNodeFileEditCount())
	}

	// An append whose if_match does not match the stat digest stops at the
	// continuation check: no read or write job is added.
	beforeRead := e5CountJobs(t, e, "std.fs.read")
	beforeWrite := e5CountJobs(t, e, "std.fs.write")
	rec, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/note.txt", "content": "x", "mode": "append", "if_match": e5SHA([]byte("other")),
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("append with if_match: %d %s", rec.Code, rec.Body.String())
	}
	parseToolJSON(t, env, &phase)
	e5CompleteStat(t, e, phase.Job.ID, original)
	if e5CountJobs(t, e, "std.fs.read") != beforeRead || e5CountJobs(t, e, "std.fs.write") != beforeWrite {
		t.Fatalf("append if_match mismatch still enqueued continuation jobs")
	}
	if e.core.PendingNodeFileEditCount() != 0 {
		t.Fatalf("pending node edits after mismatch = %d, want 0", e.core.PendingNodeFileEditCount())
	}

	// Direct continuation API: a mismatched if_match is NP_DAT603.
	readID := e5SeedReadJob(t, e, "/note.txt", "/docs", original)
	if _, ee := e.core.ApplyNodeFileAppend(ctx, "ai_1", readID, core.NodeFileAppendInput{Data: []byte("x"), IfMatch: e5SHA([]byte("other"))}); ee == nil || ee.Code != "NP_DAT603" {
		t.Fatalf("ApplyNodeFileAppend mismatch = %v, want NP_DAT603", ee)
	}
}

// e5AddPrincipal creates an AI principal with the given grant document and an
// MCP access token registered under e.tokens[id].
func e5AddPrincipal(t *testing.T, e *mcpEnv, id, grants string) {
	t.Helper()
	now := e.clock.Now().Unix()
	if err := e.st.CreatePrincipal(e.ctx, store.Principal{ID: id, Kind: "ai", Name: id, Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("CreatePrincipal(%s): %v", id, err)
	}
	if _, changed, err := e.st.PutPrincipalGrants(e.ctx, store.PrincipalGrants{PrincipalID: id, RulesJSON: grants, UpdatedAt: now}, `"1"`); err != nil || !changed {
		t.Fatalf("PutPrincipalGrants(%s): changed=%v err=%v", id, changed, err)
	}
	tok, perr := e.pr.IssueToken(e.ctx, id, principals.TokenIssueInput{Audience: "mcp", Scope: "mcp"})
	if perr != nil {
		t.Fatalf("IssueToken(%s): %v", id, perr)
	}
	e.tokens[id] = tok.Token
}

// TestE5NodeFileWriteAuthzAndMountGuards covers requirement 3's authorization
// and mount checks: default deny, another node's grant does not cover this
// node, a grant on this node allows, and a read-only mount rejects writes
// (NP_OPS715). A mount without if_match support rejects if_match writes and
// edits (NP_OPS718).
func TestE5NodeFileWriteAuthzAndMountGuards(t *testing.T) {
	e := newMCPEnv(t)
	digest := e5SHA([]byte("old"))

	// Default deny: ai_no has no grants and ai_2 only board grants.
	for _, who := range []string{"ai_no", "ai_2"} {
		_, env := e.modernCall(who, "file_write", map[string]any{
			"path": "/nodes/node_n1/docs/x.txt", "content": "x",
		}, nil)
		if code := toolErrorCode(t, env); code != "SV_AUT201" {
			t.Fatalf("%s file_write = %s, want SV_AUT201 (default deny)", who, code)
		}
	}

	// Another node's node_file.write grant does not cover node_n1.
	e5AddPrincipal(t, e, "ai_other", `[
		{"resource":"node.operation","pattern":"*","effect":"allow"},
		{"resource":"node_file.write","pattern":"/nodes/node_other/**","effect":"allow"}
	]`)
	_, env := e.modernCall("ai_other", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/x.txt", "content": "x",
	}, nil)
	if code := toolErrorCode(t, env); code != "SV_AUT201" {
		t.Fatalf("other-node grant file_write = %s, want SV_AUT201", code)
	}
	// Granting the canonical node_n1 path allows the same write.
	if _, changed, err := e.st.PutPrincipalGrants(e.ctx, store.PrincipalGrants{
		PrincipalID: "ai_other",
		RulesJSON: `[
			{"resource":"node.operation","pattern":"*","effect":"allow"},
			{"resource":"node_file.write","pattern":"/nodes/node_n1/**","effect":"allow"}
		]`,
		UpdatedAt: e.clock.Now().Unix(),
	}, `"2"`); err != nil || !changed {
		t.Fatalf("PutPrincipalGrants(ai_other allow node_n1): changed=%v err=%v", changed, err)
	}
	rec, env := e.modernCall("ai_other", "file_write", map[string]any{
		"path": "/nodes/node_n1/docs/x.txt", "content": "x",
	}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("own-node grant file_write: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Job struct {
			Operation string `json:"operation"`
		} `json:"job"`
	}
	parseToolJSON(t, env, &out)
	if out.Job.Operation != "std.fs.write" {
		t.Fatalf("own-node grant job operation = %q, want std.fs.write", out.Job.Operation)
	}

	// Read-only mount: every Node write tool is refused with NP_OPS715.
	roCalls := []struct {
		tool string
		args map[string]any
	}{
		{"file_write", map[string]any{"path": "/nodes/node_n1/ro/x.txt", "content": "x"}},
		{"file_edit", map[string]any{"path": "/nodes/node_n1/ro/x.txt", "old_string": "a", "new_string": "b"}},
		{"file_mkdir", map[string]any{"path": "/nodes/node_n1/ro/dir"}},
		{"file_delete", map[string]any{"path": "/nodes/node_n1/ro/x.txt"}},
		{"file_move", map[string]any{"src": "/nodes/node_n1/ro/x.txt", "dst": "/nodes/node_n1/ro/y.txt"}},
		{"file_move", map[string]any{"src": "/nodes/node_n1/docs/x.txt", "dst": "/nodes/node_n1/ro/y.txt"}},
	}
	for _, tc := range roCalls {
		_, env := e.modernCall("ai_1", tc.tool, tc.args, nil)
		if code := toolErrorCode(t, env); code != "NP_OPS715" {
			t.Fatalf("%s on ro mount = %s, want NP_OPS715", tc.tool, code)
		}
	}

	// Mount with supports_if_match=false rejects if_match writes and edits.
	_, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/legacy/x.txt", "content": "x", "if_match": digest,
	}, nil)
	if code := toolErrorCode(t, env); code != "NP_OPS718" {
		t.Fatalf("if_match write on legacy mount = %s, want NP_OPS718", code)
	}
	_, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/legacy/x.txt", "content": "x", "mode": "append",
	}, nil)
	if code := toolErrorCode(t, env); code != "NP_OPS718" {
		t.Fatalf("append on legacy mount = %s, want NP_OPS718", code)
	}
	_, env = e.modernCall("ai_1", "file_edit", map[string]any{
		"path": "/nodes/node_n1/legacy/x.txt", "old_string": "a", "new_string": "b",
	}, nil)
	if code := toolErrorCode(t, env); code != "NP_OPS718" {
		t.Fatalf("edit on legacy mount = %s, want NP_OPS718", code)
	}

	// A path outside any declared mount fails closed (SV_FIL101).
	_, env = e.modernCall("ai_1", "file_write", map[string]any{
		"path": "/nodes/node_n1/nomount/x.txt", "content": "x",
	}, nil)
	if code := toolErrorCode(t, env); code != "SV_FIL101" {
		t.Fatalf("write on undeclared mount = %s, want SV_FIL101", code)
	}
}
