package mcpentry

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/store"
)

func parseToolJSON(t *testing.T, env rpcEnvelope, dst any) {
	t.Helper()
	text := toolText(t, env)
	if err := json.Unmarshal([]byte(text), dst); err != nil {
		t.Fatalf("tool text is not the expected JSON: %v (%q)", err, text)
	}
}

func TestStdOps22MappingThroughMappedTools(t *testing.T) {
	e := newMCPEnv(t)
	node := e.nodeID
	waitAction := []any{map[string]any{"type": "wait"}}
	cases := []struct {
		op   string
		tool string
		args map[string]any
	}{
		{"std.fs.list", "file_list", map[string]any{"path": "/nodes/node_n1/c"}},
		{"std.fs.stat", "file_stat", map[string]any{"path": "/nodes/node_n1/c/a.txt"}},
		{"std.fs.read", "file_read", map[string]any{"path": "/nodes/node_n1/c/a.txt"}},
		{"std.fs.write", "file_write", map[string]any{"path": "/nodes/node_n1/c/a.txt", "content": "x"}},
		{"std.fs.mkdir", "file_mkdir", map[string]any{"path": "/nodes/node_n1/c/newdir"}},
		{"std.fs.move", "file_move", map[string]any{"src": "/nodes/node_n1/c/a", "dst": "/nodes/node_n1/c/b"}},
		{"std.fs.delete", "file_delete", map[string]any{"path": "/nodes/node_n1/c/a"}},
		{"std.shell.exec", "command_run", map[string]any{"node_id": node, "command": "echo hi"}},
		{"std.desktop.monitors", "monitors_list", map[string]any{"node_id": node}},
		{"std.desktop.windows", "windows_list", map[string]any{"node_id": node}},
		{"std.desktop.elements", "window_elements", map[string]any{"node_id": node, "window_id": "w1"}},
		{"std.desktop.screenshot", "screenshot", map[string]any{"node_id": node, "window_id": "w1"}},
		{"std.desktop.window", "window_state", map[string]any{"node_id": node, "window_id": "w1"}},
		{"std.input.send", "window_input", map[string]any{"node_id": node, "window_id": "w1", "actions": waitAction}},
		{"std.input.send_screen", "window_input", map[string]any{"node_id": node, "screen": "screen", "actions": waitAction}},
		{"std.clipboard.get", "clipboard_get", map[string]any{"node_id": node}},
		{"std.clipboard.set", "clipboard_set", map[string]any{"node_id": node, "text": "hi"}},
		{"std.kvm.power", "kvm_power", map[string]any{"node_id": node, "action": "on"}},
		{"std.model.list", "model_list", map[string]any{"node_id": node}},
		{"std.model.generate", "model_generate", map[string]any{"node_id": node, "prompt": "hi"}},
	}
	seenOps := map[string]bool{}
	for _, tc := range cases {
		rec, env := e.modernCall("ai_1", tc.tool, tc.args, nil)
		if rec.Code != http.StatusOK || env.Error != nil {
			t.Fatalf("%s -> %s: %d %s", tc.op, tc.tool, rec.Code, rec.Body.String())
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
		if out.Status != "queued" || out.Job.Operation != tc.op || out.Job.ID == "" {
			t.Fatalf("%s mapped to %s: status=%q job.operation=%q (want %s)", tc.tool, tc.op, out.Status, out.Job.Operation, tc.op)
		}
		seenOps[tc.op] = true
	}
	// std.node.ping and std.node.info are aggregated into briefing.
	rec, env := e.modernCall("ai_1", "briefing", map[string]any{}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("briefing: %d %s", rec.Code, rec.Body.String())
	}
	var snap struct {
		Nodes []struct {
			NodeID       string   `json:"node_id"`
			Capabilities []string `json:"capabilities"`
		} `json:"nodes"`
		LatestSeq   *int64 `json:"latest_seq"`
		StreamEpoch string `json:"stream_epoch"`
	}
	parseToolJSON(t, env, &snap)
	foundNode := false
	for _, n := range snap.Nodes {
		if n.NodeID == node {
			foundNode = true
			for _, op := range []string{"std.node.ping", "std.node.info"} {
				if !containsString(n.Capabilities, op) {
					t.Errorf("briefing capabilities missing %s", op)
				} else if !seenOps[op] {
					seenOps[op] = true
				}
			}
		}
	}
	if !foundNode {
		t.Fatalf("briefing snapshot missing node %s", node)
	}
	if snap.LatestSeq == nil || snap.StreamEpoch == "" {
		t.Errorf("briefing snapshot must include latest_seq and stream_epoch: %+v", snap)
	}
	for _, op := range stdOps22 {
		if !seenOps[op] {
			t.Errorf("std operation %s was not exercised through its mapped tool", op)
		}
	}
}

func TestToolExecutionFailuresAreResultIsErrorAndAuthzParity(t *testing.T) {
	e := newMCPEnv(t)

	// 1. No grant: MCP command_run and direct jobs.Enqueue deny with the same code.
	rec, env := e.modernCall("ai_no", "command_run", map[string]any{"node_id": e.nodeID, "command": "echo hi"}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("no-grant command_run must be HTTP 200 result.isError: %d %s", rec.Code, rec.Body.String())
	}
	mcpCode := toolErrorCode(t, env)
	_, jerr := e.jobs.Enqueue(e.ctx, jobs.EnqueueInput{
		PrincipalID: "ai_no", NodeID: e.nodeID, Operation: "std.shell.exec", Args: json.RawMessage(`{"command":"echo hi"}`),
	})
	if jerr == nil {
		t.Fatal("direct Enqueue unexpectedly allowed ai_no")
	}
	if mcpCode != jerr.Code {
		t.Fatalf("no-grant code mismatch: MCP %s vs jobs.Enqueue %s", mcpCode, jerr.Code)
	}

	// 2. Operation stop: NP_* denial is normalized to result.isError:true (HTTP
	// 200, never a JSON-RPC error) and matches direct Enqueue.
	e2 := newMCPEnv(t)
	now := e2.clock.Now().Unix()
	if err := e2.st.StopCreate(e2.ctx, store.Stop{ID: "stop_1", Scope: "all", Reason: "test", CreatedAt: now, CreatedBy: "owner_1"}); err != nil {
		t.Fatalf("StopCreate: %v", err)
	}
	rec, env = e2.modernCall("ai_1", "command_run", map[string]any{"node_id": e2.nodeID, "command": "echo hi"}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("stopped command_run = %d %s", rec.Code, rec.Body.String())
	}
	mcpCode = toolErrorCode(t, env)
	if !strings.HasPrefix(mcpCode, "NP_") {
		t.Fatalf("stop denial code = %s, want an NP_* code", mcpCode)
	}
	_, jerr = e2.jobs.Enqueue(e2.ctx, jobs.EnqueueInput{
		PrincipalID: "ai_1", NodeID: e2.nodeID, Operation: "std.shell.exec", Args: json.RawMessage(`{"command":"echo hi"}`),
	})
	if jerr == nil || jerr.Code != mcpCode {
		t.Fatalf("stop code mismatch: MCP %s vs jobs.Enqueue %v", mcpCode, jerr)
	}

	// 3. Unapproved operation (pending dev.acme.echo) via node_call matches Enqueue.
	e3 := newMCPEnv(t)
	rec, env = e3.modernCall("ai_1", "node_call", map[string]any{"node_id": e3.nodeID, "op": "dev.acme.echo", "args": map[string]any{}}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("unapproved node_call = %d %s", rec.Code, rec.Body.String())
	}
	mcpCode = toolErrorCode(t, env)
	_, jerr = e3.jobs.Enqueue(e3.ctx, jobs.EnqueueInput{
		PrincipalID: "ai_1", NodeID: e3.nodeID, Operation: "dev.acme.echo", Args: json.RawMessage(`{}`),
	})
	if jerr == nil || jerr.Code != mcpCode {
		t.Fatalf("unapproved op code mismatch: MCP %s vs jobs.Enqueue %v", mcpCode, jerr)
	}

	// 4. node_call on an undeclared x.* operation queues a job.
	rec, env = e3.modernCall("ai_1", "node_call", map[string]any{"node_id": e3.nodeID, "op": "x.acme.probe", "args": map[string]any{"a": 1}}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("node_call x.* = %d %s", rec.Code, rec.Body.String())
	}
	var q struct {
		Status string `json:"status"`
		Job    struct {
			Operation string `json:"operation"`
		} `json:"job"`
	}
	parseToolJSON(t, env, &q)
	if q.Status != "queued" || q.Job.Operation != "x.acme.probe" {
		t.Fatalf("node_call x.* = %+v (%s)", q, env.Result)
	}

	// 5. arguments must be an object, and unknown arguments are rejected.
	rec, env = e3.modernCall("ai_1", "whoami", map[string]any{"bogus": true}, nil)
	if rec.Code != http.StatusOK || env.Error == nil || env.Error.Data["suzume_code"] != "MC_TOL101" {
		t.Fatalf("unknown argument = %d %s, want MC_TOL101", rec.Code, rec.Body.String())
	}
}

// TestMCPIdempotencyUnifiedEncrypted pins Q6 A: non-job MCP idempotency lives
// in the shared idempotency_keys table with the replayable response sealed by
// AES-256-GCM under the KEK (never plaintext), and the same (principal_id, key)
// namespace collides across MCP tools and jobs.Enqueue with SV_REQ401.
func TestMCPIdempotencyUnifiedEncrypted(t *testing.T) {
	e := newMCPEnv(t)

	// 1. Stored row: endpoint mcp:<tool>, encrypted blob, no plaintext.
	mailArgs := map[string]any{
		"to": []any{"ai_2"}, "subject": "secret-subject-xyz9", "body": "secret-body-xyz9",
		"idempotency_key": "mail-enc-1",
	}
	_, first := e.modernCall("ai_1", "mail_send", mailArgs, nil)
	if first.Error != nil {
		t.Fatalf("mail_send failed: %+v", first.Error)
	}
	rec, found, err := e.st.IdempotencyGet(e.ctx, "ai_1", "mail-enc-1", e.clock.Now().Unix())
	if err != nil || !found {
		t.Fatalf("IdempotencyGet = found %v err %v", found, err)
	}
	if rec.Endpoint != "mcp:mail_send" || rec.RequestHash == "" || len(rec.ResponseJSONEnc) == 0 {
		t.Fatalf("stored idempotency row = %+v", rec)
	}
	for _, leak := range []string{"secret-subject-xyz9", "secret-body-xyz9", "subject", `"id"`} {
		if bytes.Contains(rec.ResponseJSONEnc, []byte(leak)) {
			t.Fatalf("idempotency_keys.response_json_enc contains plaintext %q", leak)
		}
	}
	aad := "idempotency_keys|ai_1|mail-enc-1|mcp:mail_send"
	plain, oerr := crypto.Open(e.kek, aad, rec.ResponseJSONEnc)
	var decrypted map[string]any
	if oerr != nil || json.Unmarshal(plain, &decrypted) != nil || decrypted["id"] == nil {
		t.Fatalf("stored response does not decrypt with the bound AAD: err=%v plain=%q", oerr, plain)
	}
	if _, wrongErr := crypto.Open(e.kek, "idempotency_keys|ai_1|mail-enc-1|mcp:file_write", rec.ResponseJSONEnc); wrongErr == nil {
		t.Fatalf("response opened under a different AAD")
	}

	// 2. Identical replay decrypts and returns the stored response without
	// executing again (only one message exists).
	_, replay := e.modernCall("ai_1", "mail_send", mailArgs, nil)
	if replay.Error != nil {
		t.Fatalf("mail_send replay failed: %+v", replay.Error)
	}
	var mf1, mf2 struct {
		ID string `json:"id"`
	}
	parseToolJSON(t, first, &mf1)
	parseToolJSON(t, replay, &mf2)
	if mf1.ID == "" || mf1.ID != mf2.ID {
		t.Fatalf("replay id = %q, want %q", mf2.ID, mf1.ID)
	}
	_, ml := e.modernCall("ai_1", "mail_list", map[string]any{}, nil)
	var mlist struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	parseToolJSON(t, ml, &mlist)
	if len(mlist.Messages) != 1 {
		t.Fatalf("mail_list after replay = %d messages, want 1", len(mlist.Messages))
	}

	// 3. Same key + different request -> SV_REQ401 (already covered too, kept
	// here on the unified path).
	_, diff := e.modernCall("ai_1", "mail_send", map[string]any{
		"to": []any{"ai_2"}, "subject": "other", "body": "secret-body-xyz9", "idempotency_key": "mail-enc-1",
	}, nil)
	if code := toolErrorCode(t, diff); code != "SV_REQ401" {
		t.Fatalf("different request same key = %s, want SV_REQ401", code)
	}

	// 4. One namespace across MCP and jobs: a key first used by a job collides
	// with mail_send and vice versa.
	_, jobFirst := e.modernCall("ai_1", "command_run", map[string]any{
		"node_id": e.nodeID, "command": "echo unified", "idempotency_key": "shared-job-first",
	}, nil)
	if jobFirst.Error != nil {
		t.Fatalf("command_run failed: %+v", jobFirst.Error)
	}
	_, mcpAfterJob := e.modernCall("ai_1", "mail_send", map[string]any{
		"to": []any{"ai_2"}, "subject": "s", "body": "b", "idempotency_key": "shared-job-first",
	}, nil)
	if code := toolErrorCode(t, mcpAfterJob); code != "SV_REQ401" {
		t.Fatalf("mail_send reusing a job key = %s, want SV_REQ401", code)
	}
	_, mcpFirst := e.modernCall("ai_1", "mail_send", map[string]any{
		"to": []any{"ai_2"}, "subject": "s2", "body": "b2", "idempotency_key": "shared-mcp-first",
	}, nil)
	if mcpFirst.Error != nil {
		t.Fatalf("mail_send failed: %+v", mcpFirst.Error)
	}
	_, jobAfterMCP := e.modernCall("ai_1", "command_run", map[string]any{
		"node_id": e.nodeID, "command": "echo unified 2", "idempotency_key": "shared-mcp-first",
	}, nil)
	if code := toolErrorCode(t, jobAfterMCP); code != "SV_REQ401" {
		t.Fatalf("command_run reusing an MCP key = %s, want SV_REQ401", code)
	}
}

func TestIdempotencyAndFPS(t *testing.T) {
	e := newMCPEnv(t)

	// command_run idempotency (jobs.Enqueue idempotency_keys path).
	args := map[string]any{"node_id": e.nodeID, "command": "echo hi", "idempotency_key": "cmd-key-1"}
	_, env1 := e.modernCall("ai_1", "command_run", args, nil)
	_, env2 := e.modernCall("ai_1", "command_run", args, nil)
	var r1, r2 struct {
		Status string `json:"status"`
		Job    struct {
			ID string `json:"id"`
		} `json:"job"`
	}
	parseToolJSON(t, env1, &r1)
	parseToolJSON(t, env2, &r2)
	if r1.Job.ID == "" || r1.Job.ID != r2.Job.ID || r2.Status != "replayed" {
		t.Fatalf("command_run idempotency: first=%+v second=%+v", r1, r2)
	}
	// Same key with different arguments is 409 SV_REQ401 (result.isError).
	_, env3 := e.modernCall("ai_1", "command_run", map[string]any{"node_id": e.nodeID, "command": "echo OTHER", "idempotency_key": "cmd-key-1"}, nil)
	if code := toolErrorCode(t, env3); code != "SV_REQ401" {
		t.Fatalf("command_run key reuse code = %s, want SV_REQ401", code)
	}

	// mail_send idempotency (shared idempotency_keys path, Q6 A).
	mailArgs := map[string]any{"to": []any{"ai_2"}, "subject": "hello", "body": "world", "idempotency_key": "mail-key-1"}
	_, m1 := e.modernCall("ai_1", "mail_send", mailArgs, nil)
	_, m2 := e.modernCall("ai_1", "mail_send", mailArgs, nil)
	var mf1, mf2 struct {
		ID string `json:"id"`
	}
	parseToolJSON(t, m1, &mf1)
	parseToolJSON(t, m2, &mf2)
	if mf1.ID == "" || mf1.ID != mf2.ID {
		t.Fatalf("mail_send idempotency: first=%q second=%q", mf1.ID, mf2.ID)
	}
	_, ml := e.modernCall("ai_1", "mail_list", map[string]any{}, nil)
	var mlist struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	parseToolJSON(t, ml, &mlist)
	if len(mlist.Messages) != 1 {
		t.Fatalf("mail_list after idempotent send = %d messages, want 1", len(mlist.Messages))
	}
	_, m3 := e.modernCall("ai_1", "mail_send", map[string]any{"to": []any{"ai_2"}, "subject": "different", "body": "world", "idempotency_key": "mail-key-1"}, nil)
	if code := toolErrorCode(t, m3); code != "SV_REQ401" {
		t.Fatalf("mail_send key reuse code = %s, want SV_REQ401", code)
	}

	// file_write idempotency: retry replays the same file generation.
	fwArgs := map[string]any{"path": "/server/docs/idem.txt", "content": "hello", "idempotency_key": "fw-key-1"}
	_, f1 := e.modernCall("ai_1", "file_write", fwArgs, nil)
	_, f2 := e.modernCall("ai_1", "file_write", fwArgs, nil)
	var file1, file2 struct {
		ID      string `json:"id"`
		Version int    `json:"version"`
	}
	parseToolJSON(t, f1, &file1)
	parseToolJSON(t, f2, &file2)
	if file1.ID == "" || file1.ID != file2.ID || file1.Version != 1 || file2.Version != 1 {
		t.Fatalf("file_write idempotency: first=%+v second=%+v", file1, file2)
	}
	_, fv := e.modernCall("ai_1", "file_versions", map[string]any{"path": "/server/docs/idem.txt"}, nil)
	var vers struct {
		Versions []map[string]any `json:"versions"`
	}
	parseToolJSON(t, fv, &vers)
	if len(vers.Versions) != 1 {
		t.Fatalf("file_versions after idempotent write = %d, want 1", len(vers.Versions))
	}

	// fps valid range: live screenshot with fps=5 queues with fps 5.
	_, shot := e.modernCall("ai_1", "screenshot", map[string]any{"node_id": e.nodeID, "live": true, "fps": 5, "max_frames": 3}, nil)
	var sr struct {
		Status string `json:"status"`
		Job    struct {
			FPS       *int `json:"fps"`
			MaxFrames *int `json:"max_frames"`
			Live      bool `json:"live"`
		} `json:"job"`
	}
	parseToolJSON(t, shot, &sr)
	if sr.Status != "queued" || sr.Job.FPS == nil || *sr.Job.FPS != 5 || sr.Job.MaxFrames == nil || *sr.Job.MaxFrames != 3 || !sr.Job.Live {
		t.Fatalf("live screenshot job = %+v", sr)
	}
}

func TestFileToolsAndAuditRedaction(t *testing.T) {
	e := newMCPEnv(t)
	call := func(tool string, args map[string]any) rpcEnvelope {
		t.Helper()
		rec, env := e.modernCall("ai_1", tool, args, nil)
		if rec.Code != http.StatusOK || env.Error != nil {
			t.Fatalf("%s: %d %s", tool, rec.Code, rec.Body.String())
		}
		return env
	}
	// file_write
	var fw struct {
		ID      string `json:"id"`
		Version int    `json:"version"`
		Path    string `json:"path"`
	}
	parseToolJSON(t, call("file_write", map[string]any{"path": "/server/docs/note.txt", "content": "hello SECRET-CONTENT-XYZ"}), &fw)
	if fw.ID == "" || fw.Version != 1 {
		t.Fatalf("file_write = %+v", fw)
	}
	// file_read
	var fr struct {
		Content string `json:"content"`
		EO      bool   `json:"eof"`
		Size    int64  `json:"size"`
	}
	parseToolJSON(t, call("file_read", map[string]any{"path": "/server/docs/note.txt"}), &fr)
	if fr.Content != "hello SECRET-CONTENT-XYZ" || !fr.EO || fr.Size != int64(len(fr.Content)) {
		t.Fatalf("file_read = %+v", fr)
	}
	// file_stat
	var fs struct {
		Path  string `json:"path"`
		IsDir bool   `json:"is_dir"`
		Size  int64  `json:"size"`
	}
	parseToolJSON(t, call("file_stat", map[string]any{"path": "/server/docs/note.txt"}), &fs)
	if fs.IsDir || fs.Size != int64(len(fr.Content)) {
		t.Fatalf("file_stat = %+v", fs)
	}
	// file_edit -> version 2
	parseToolJSON(t, call("file_edit", map[string]any{"path": "/server/docs/note.txt", "old_string": "SECRET-CONTENT-XYZ", "new_string": "there"}), &fw)
	if fw.Version != 2 {
		t.Fatalf("file_edit version = %d, want 2", fw.Version)
	}
	parseToolJSON(t, call("file_read", map[string]any{"path": "/server/docs/note.txt"}), &fr)
	if fr.Content != "hello there" {
		t.Fatalf("after edit content = %q", fr.Content)
	}
	// file_versions + file_restore
	var vers struct {
		Versions []struct {
			ID      string `json:"id"`
			Version int    `json:"version"`
		} `json:"versions"`
	}
	parseToolJSON(t, call("file_versions", map[string]any{"path": "/server/docs/note.txt"}), &vers)
	if len(vers.Versions) != 2 {
		t.Fatalf("file_versions = %d, want 2", len(vers.Versions))
	}
	oldID := vers.Versions[len(vers.Versions)-1].ID
	var restored struct {
		Version int `json:"version"`
	}
	parseToolJSON(t, call("file_restore", map[string]any{"file_id": oldID}), &restored)
	if restored.Version != 3 {
		t.Fatalf("file_restore version = %d, want 3", restored.Version)
	}
	// file_list, file_search, file_probe, file_stats
	var list struct {
		Files []map[string]any `json:"files"`
	}
	parseToolJSON(t, call("file_list", map[string]any{"path": "/server/docs"}), &list)
	if len(list.Files) != 1 {
		t.Fatalf("file_list = %d files, want 1", len(list.Files))
	}
	parseToolJSON(t, call("file_search", map[string]any{"query": "note"}), &list)
	if len(list.Files) != 1 {
		t.Fatalf("file_search = %d files, want 1", len(list.Files))
	}
	var probe struct {
		Kind string `json:"kind"`
	}
	parseToolJSON(t, call("file_probe", map[string]any{"path": "/server/docs/note.txt"}), &probe)
	if probe.Kind != "text" {
		t.Fatalf("file_probe kind = %q", probe.Kind)
	}
	var stats map[string]any
	parseToolJSON(t, call("file_stats", map[string]any{}), &stats)
	if _, ok := stats["storage_used_bytes"]; !ok {
		t.Fatalf("file_stats = %v", stats)
	}
	// file_mkdir, file_copy, file_move, file_delete
	parseToolJSON(t, call("file_mkdir", map[string]any{"path": "/server/docs/sub", "parents": true}), &map[string]any{})
	parseToolJSON(t, call("file_copy", map[string]any{"src": "/server/docs/note.txt", "dst": "/server/docs/copy.txt"}), &fw)
	parseToolJSON(t, call("file_move", map[string]any{"src": "/server/docs/copy.txt", "dst": "/server/docs/moved.txt"}), &map[string]any{})
	var del struct {
		Deleted bool `json:"deleted"`
	}
	parseToolJSON(t, call("file_delete", map[string]any{"path": "/server/docs/moved.txt"}), &del)
	if !del.Deleted {
		t.Fatal("file_delete did not delete")
	}
	_, envDel := e.modernCall("ai_1", "file_delete", map[string]any{"path": "/server/docs/moved.txt"}, nil)
	if code := toolErrorCode(t, envDel); code != "SV_FIL301" {
		t.Fatalf("deleting a missing file = %s, want SV_FIL301", code)
	}
	// file_archive / file_extract
	var arch struct {
		SHA256  string `json:"sha256"`
		Entries int    `json:"entries"`
	}
	parseToolJSON(t, call("file_archive", map[string]any{"paths": []any{"/server/docs/note.txt"}}), &arch)
	if arch.SHA256 == "" || arch.Entries != 1 {
		t.Fatalf("file_archive = %+v", arch)
	}
	var ext struct {
		Files []map[string]any `json:"files"`
	}
	parseToolJSON(t, call("file_extract", map[string]any{"sha256": arch.SHA256}), &ext)
	if len(ext.Files) != 1 {
		t.Fatalf("file_extract = %+v", ext)
	}
	// file_share_create / list / revoke
	var sh struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	parseToolJSON(t, call("file_share_create", map[string]any{"path": "/server/docs/note.txt", "ttl_sec": 3600, "max_hits": 2}), &sh)
	if sh.ID == "" || sh.Token == "" {
		t.Fatalf("file_share_create = %+v", sh)
	}
	var shl struct {
		Shares []struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		} `json:"shares"`
	}
	parseToolJSON(t, call("file_share_list", map[string]any{}), &shl)
	if len(shl.Shares) != 1 || shl.Shares[0].ID != sh.ID || shl.Shares[0].Token != "" {
		t.Fatalf("file_share_list = %+v", shl)
	}
	var revoked struct {
		RevokedAt *int64 `json:"revoked_at"`
	}
	parseToolJSON(t, call("file_share_revoke", map[string]any{"share_id": sh.ID}), &revoked)
	if revoked.RevokedAt == nil {
		t.Fatalf("file_share_revoke = %+v", revoked)
	}

	// Audit: tool executions are recorded and arguments are redacted.
	sawFileWrite := false
	for _, row := range e.auditLogs() {
		if row.Action != "mcp.tool.called" {
			continue
		}
		if strings.Contains(row.DetailJSON, "SECRET-CONTENT-XYZ") {
			t.Fatalf("audit detail leaked file content: %s", row.DetailJSON)
		}
		if row.TargetID == "file_write" {
			sawFileWrite = true
			if row.ActorType != "ai" || row.ActorID != "ai_1" {
				t.Errorf("audit actor = %s/%s, want ai/ai_1", row.ActorType, row.ActorID)
			}
			if !strings.Contains(row.DetailJSON, `"tool":"file_write"`) || !strings.Contains(row.DetailJSON, "sha256=") {
				t.Errorf("audit detail = %s, want tool name and redacted content digest", row.DetailJSON)
			}
		}
	}
	if !sawFileWrite {
		t.Fatal("no mcp.tool.called audit row for file_write")
	}
}

func TestLargeToolOutputReturnsSuzumeRef(t *testing.T) {
	e := newMCPEnv(t)
	// Seed a large /server file directly through the files service (the MCP
	// body limit is 64 KiB, so the file is created server-side).
	big := bytes.Repeat([]byte("a"), 90000)
	if _, fe := e.core.Files().WriteFile(e.ctx, files.WriteInput{
		PrincipalID: "ai_1", Path: "/server/docs/big.txt", Content: big, Mode: "posix", CaseSensitive: true,
	}); fe != nil {
		t.Fatalf("seed big file: %v", fe)
	}
	rec, env := e.modernCall("ai_1", "file_read", map[string]any{"path": "/server/docs/big.txt"}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("file_read big = %d %s", rec.Code, rec.Body.String())
	}
	var ref struct {
		Ref  string `json:"$suzume_ref"`
		Size int    `json:"size"`
		Path string `json:"path"`
	}
	parseToolJSON(t, env, &ref)
	if !strings.HasPrefix(ref.Ref, "cas:") || len(ref.Ref) != len("cas:")+64 || ref.Size <= maxInlineResultBytes || ref.Path == "" {
		t.Fatalf("large output ref = %+v", ref)
	}
}

func TestCommonCommunicationAndGuideTools(t *testing.T) {
	e := newMCPEnv(t)
	call := func(tool string, args map[string]any) rpcEnvelope {
		t.Helper()
		rec, env := e.modernCall("ai_1", tool, args, nil)
		if rec.Code != http.StatusOK || env.Error != nil {
			t.Fatalf("%s: %d %s", tool, rec.Code, rec.Body.String())
		}
		return env
	}
	// whoami
	var who struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Grants []any  `json:"grants"`
	}
	parseToolJSON(t, call("whoami", map[string]any{}), &who)
	if who.ID != "ai_1" || who.Name != "ai-one" || len(who.Grants) == 0 {
		t.Fatalf("whoami = %+v", who)
	}
	// directory_list
	var dir struct {
		Owner []any `json:"owner"`
		AI    []any `json:"ai"`
		Node  []any `json:"node"`
	}
	parseToolJSON(t, call("directory_list", map[string]any{}), &dir)
	if len(dir.Owner) == 0 || len(dir.AI) == 0 || len(dir.Node) == 0 {
		t.Fatalf("directory_list = %+v", dir)
	}
	// check_access
	var ca struct {
		Allowed bool   `json:"allowed"`
		Code    string `json:"code"`
	}
	parseToolJSON(t, call("check_access", map[string]any{"resource": "server_file.read", "path": "/server/docs/x"}), &ca)
	if !ca.Allowed {
		t.Fatalf("check_access allowed=false: %+v", ca)
	}
	_, noEnv := e.modernCall("ai_no", "check_access", map[string]any{"resource": "server_file.read", "path": "/server/docs/x"}, nil)
	parseToolJSON(t, noEnv, &ca)
	if ca.Allowed || ca.Code == "" {
		t.Fatalf("check_access ai_no = %+v", ca)
	}
	// node_ops includes the declared input_schema of dev.acme.echo
	var ops struct {
		Operations []struct {
			Name        string         `json:"name"`
			Status      string         `json:"status"`
			InputSchema map[string]any `json:"input_schema"`
		} `json:"operations"`
	}
	parseToolJSON(t, call("node_ops", map[string]any{"node_id": e.nodeID}), &ops)
	foundDev := false
	for _, o := range ops.Operations {
		if o.Name == "dev.acme.echo" {
			foundDev = true
			if o.Status != "pending" || o.InputSchema == nil {
				t.Errorf("dev.acme.echo op = %+v", o)
			}
		}
	}
	if !foundDev || len(ops.Operations) != 24 {
		t.Fatalf("node_ops = %d ops, dev found=%v", len(ops.Operations), foundDev)
	}
	// jobs_list / job_get / ownership check
	call("command_run", map[string]any{"node_id": e.nodeID, "command": "echo 1"})
	var jl struct {
		Jobs []struct {
			ID string `json:"id"`
		} `json:"jobs"`
	}
	parseToolJSON(t, call("jobs_list", map[string]any{}), &jl)
	if len(jl.Jobs) != 1 {
		t.Fatalf("jobs_list = %d jobs, want 1", len(jl.Jobs))
	}
	parseToolJSON(t, call("job_get", map[string]any{"job_id": jl.Jobs[0].ID}), &map[string]any{})
	_, otherGet := e.modernCall("ai_2", "job_get", map[string]any{"job_id": jl.Jobs[0].ID}, nil)
	if code := toolErrorCode(t, otherGet); code != "SV_AUT201" {
		t.Fatalf("foreign job_get = %s, want SV_AUT201", code)
	}
	var al struct {
		Approvals []any `json:"approvals"`
	}
	parseToolJSON(t, call("approvals_list", map[string]any{}), &al)
	// node_sign_set
	var sign struct {
		State string `json:"state"`
	}
	parseToolJSON(t, call("node_sign_set", map[string]any{"node_id": e.nodeID, "state": "in_use"}), &sign)
	if sign.State != "in_use" {
		t.Fatalf("node_sign_set state = %q", sign.State)
	}

	// Board threads + posts + mail errors.
	var th struct {
		ID string `json:"id"`
	}
	parseToolJSON(t, call("board_thread_create", map[string]any{"title": "T1", "body": "B1", "idempotency_key": "th-1"}), &th)
	if th.ID == "" {
		t.Fatal("board_thread_create returned no id")
	}
	var thl struct {
		Threads []struct {
			ID string `json:"id"`
		} `json:"threads"`
	}
	parseToolJSON(t, call("board_threads_list", map[string]any{}), &thl)
	if len(thl.Threads) != 1 {
		t.Fatalf("board_threads_list = %d", len(thl.Threads))
	}
	var post struct {
		ID string `json:"id"`
	}
	parseToolJSON(t, call("board_post_create", map[string]any{"thread_id": th.ID, "body": "reply"}), &post)
	var detail struct {
		Posts []any `json:"posts"`
	}
	parseToolJSON(t, call("board_thread_get", map[string]any{"thread_id": th.ID}), &detail)
	if len(detail.Posts) != 2 {
		t.Fatalf("thread posts = %d, want 2", len(detail.Posts))
	}
	// mail_send to a missing recipient -> board error normalized to isError.
	_, badMail := e.modernCall("ai_1", "mail_send", map[string]any{"to": []any{"ghost"}, "subject": "s", "body": "b"}, nil)
	if code := toolErrorCode(t, badMail); code != "BO_RES302" {
		t.Fatalf("mail to missing recipient = %s, want BO_RES302", code)
	}
	// mail_get
	_, sent := e.modernCall("ai_1", "mail_send", map[string]any{"to": []any{"ai_2"}, "subject": "subj", "body": "body"}, nil)
	var sentMail struct {
		ID string `json:"id"`
	}
	parseToolJSON(t, sent, &sentMail)
	var gotMail struct {
		ID      string `json:"id"`
		Subject string `json:"subject"`
	}
	parseToolJSON(t, call("mail_get", map[string]any{"mail_id": sentMail.ID}), &gotMail)
	if gotMail.Subject != "subj" {
		t.Fatalf("mail_get = %+v", gotMail)
	}

	// Guides: propose -> list -> get.
	var prop struct {
		ID         string `json:"id"`
		ProposedBy string `json:"proposed_by"`
	}
	parseToolJSON(t, call("guide_propose", map[string]any{"title": "Useful guide", "body": "steps"}), &prop)
	if prop.ID == "" || prop.ProposedBy != "ai_1" {
		t.Fatalf("guide_propose = %+v", prop)
	}
	var pl struct {
		Proposals []struct {
			ID string `json:"id"`
		} `json:"proposals"`
	}
	parseToolJSON(t, call("guide_proposals_list", map[string]any{}), &pl)
	if len(pl.Proposals) != 1 || pl.Proposals[0].ID != prop.ID {
		t.Fatalf("guide_proposals_list = %+v", pl)
	}
	parseToolJSON(t, call("guide_proposal_get", map[string]any{"proposal_id": prop.ID}), &prop)
	var gl struct {
		Guides []any `json:"guides"`
	}
	parseToolJSON(t, call("guides_list", map[string]any{}), &gl)
	if gl.Guides == nil {
		t.Fatal("guides_list must return an array (empty when no approved guides)")
	}
}
