package nodes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// manifestFixture builds a manifest object with the given operations/docs
// and returns its JSON encoding.
func manifestJSON(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return b
}

func officialObjects(t *testing.T) map[string]map[string]any {
	t.Helper()
	ops, err := snp.LoadOfficialOperations()
	if err != nil {
		t.Fatalf("LoadOfficialOperations: %v", err)
	}
	out := map[string]map[string]any{}
	for name, op := range ops {
		var m map[string]any
		if err := json.Unmarshal(op.Raw, &m); err != nil {
			t.Fatalf("unmarshal official op %s: %v", name, err)
		}
		out[name] = m
	}
	return out
}

// statusOf returns the approval status of op in a manifest status document.
func statusOf(st *ManifestStatus, op string) (ManifestOperationStatus, bool) {
	for _, o := range st.Operations {
		if o.Name == op {
			return o, true
		}
	}
	return ManifestOperationStatus{}, false
}

// TestManifestAutoApprovalOnlyForExactOfficialStdOps covers the acceptance
// criteria: an exact official std.* definition is approved (approved_hash
// recorded), a std.* definition that differs by a single field is pending and
// dev.* / x.* are pending.
func TestManifestAutoApprovalOnlyForExactOfficialStdOps(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	nodeID, _, _ := env.approvedNode(t, "manifest-node")
	official := officialObjects(t)

	// One-field-different std.* definition: change one value of std.node.info.
	diff := map[string]any{}
	for k, v := range official["std.node.info"] {
		diff[k] = v
	}
	diff["idempotent"] = false // official std.node.info is idempotent: true
	// Verify it really is a different definition hash.
	offRaw, _ := json.Marshal(official["std.node.info"])
	diffRaw, _ := json.Marshal(diff)
	offHash, _ := snp.JCSHash(offRaw)
	diffHash, _ := snp.JCSHash(diffRaw)
	if offHash == diffHash {
		t.Fatalf("fixture error: modified std.node.info has the official hash")
	}
	pingRaw, _ := json.Marshal(official["std.node.ping"])
	pingHash, _ := snp.JCSHash(pingRaw)

	devOp := map[string]any{"name": "dev.acme.echo", "input_schema": map[string]any{"type": "object", "properties": map[string]any{}}}
	xOp := map[string]any{"name": "x.io.example.probe", "input_schema": map[string]any{"type": "object", "properties": map[string]any{}}}
	body := manifestJSON(t, map[string]any{
		"mounts": []any{map[string]any{
			"mount": "/c", "path_style": "windows", "case_sensitive": false, "access": "rw",
			"allowed_mime": []string{"*/*"}, "backend": "local",
		}},
		"features":   map[string]any{"std.input.overlay": true},
		"limits":     map[string]any{"content_max_bytes": 1024},
		"operations": []any{official["std.node.ping"], diff, devOp, xOp},
		"docs": []any{map[string]any{
			"id": "overview", "title": "Node Usage", "format": "markdown", "content": "# hello\n",
			"hash": "sha256:" + sha256HexString("# hello\n"),
		}},
	})

	st, pe := env.svc.ManifestPut(ctx, nodeID, body)
	if pe != nil {
		t.Fatalf("ManifestPut: %v", pe)
	}
	wantHashes := map[string]string{"std.node.ping": pingHash, "std.node.info": diffHash}
	for _, tc := range []struct {
		op     string
		status string
		hash   string
	}{
		{"std.node.ping", store.NodeOpApproved, ""},
		{"std.node.info", store.NodeOpPending, ""},
		{"dev.acme.echo", store.NodeOpPending, ""},
		{"x.io.example.probe", store.NodeOpPending, ""},
	} {
		got, ok := statusOf(st, tc.op)
		if !ok {
			t.Fatalf("operation %s missing from status", tc.op)
		}
		if got.Status != tc.status {
			t.Errorf("%s status = %s, want %s", tc.op, got.Status, tc.status)
		}
		if h, known := wantHashes[tc.op]; known && got.Hash != h {
			t.Errorf("%s hash = %s, want %s", tc.op, got.Hash, h)
		}
	}
	// approved_hash is recorded only for the exact official std.* operation.
	op, gerr := env.st.NodeOperationGet(ctx, nodeID, "std.node.ping")
	if gerr != nil {
		t.Fatalf("NodeOperationGet: %v", gerr)
	}
	if op.ApprovalStatus != store.NodeOpApproved || op.ApprovedHash != pingHash || op.ApprovedBy != store.AutoApprovedBy {
		t.Errorf("std.node.ping row = %+v, want approved with approved_hash=%s by %s", op, pingHash, store.AutoApprovedBy)
	}
	for _, name := range []string{"std.node.info", "dev.acme.echo", "x.io.example.probe"} {
		row, e := env.st.NodeOperationGet(ctx, nodeID, name)
		if e != nil {
			t.Fatalf("NodeOperationGet(%s): %v", name, e)
		}
		if row.ApprovalStatus != store.NodeOpPending || row.ApprovedHash != "" || row.ApprovedBy != "" {
			t.Errorf("%s row = %+v, want pending with empty approved_hash", name, row)
		}
	}
	// Docs are quarantined: pending, keyed by (doc_id, hash).
	docs, derr := env.st.NodeDocList(ctx, nodeID)
	if derr != nil || len(docs) != 1 {
		t.Fatalf("NodeDocList = %v, %v", docs, derr)
	}
	if docs[0].ApprovalStatus != store.NodeOpPending || docs[0].DocID != "overview" {
		t.Errorf("doc = %+v, want pending overview", docs[0])
	}
	if len(st.Docs) != 1 || st.Docs[0].Status != store.NodeOpPending || st.Docs[0].ID != "overview" {
		t.Errorf("status docs = %+v, want pending overview", st.Docs)
	}

	// Execution check: the approved exact op passes with its hash, the
	// pending ones are grant-layer denials.
	if e := env.svc.CheckOperationExecution(ctx, nodeID, "std.node.ping", pingHash); e != nil {
		t.Errorf("CheckOperationExecution(std.node.ping) = %v, want nil", e)
	}
	if e := env.svc.CheckOperationExecution(ctx, nodeID, "dev.acme.echo", ""); e == nil || e.Code != "NP_AUT205" || e.Layer != errors.LayerGrant {
		t.Errorf("CheckOperationExecution(dev.acme.echo) = %v, want NP_AUT205 layer grant", e)
	}
	if e := env.svc.CheckOperationExecution(ctx, nodeID, "std.node.info", diffHash); e == nil || e.Code != "NP_AUT205" || e.Layer != errors.LayerGrant {
		t.Errorf("CheckOperationExecution(changed std.node.info) = %v, want NP_AUT205 layer grant", e)
	}

	// A second manifest PUT (same content) must NOT auto-approve the pending
	// operations again: the one-shot window was consumed by the first PUT.
	st2, pe := env.svc.ManifestPut(ctx, nodeID, body)
	if pe != nil {
		t.Fatalf("second ManifestPut: %v", pe)
	}
	for _, name := range []string{"std.node.info", "dev.acme.echo", "x.io.example.probe"} {
		if got, _ := statusOf(st2, name); got.Status != store.NodeOpPending {
			t.Errorf("after second PUT %s status = %s, want pending", name, got.Status)
		}
	}
}

// TestHashChangeResetsApprovalAndOldHashRejected covers: after an approval,
// changing the operation definition returns it to pending with approved_hash
// cleared, and executing with the old approved_hash is NP_JOB502.
func TestHashChangeResetsApprovalAndOldHashRejected(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	nodeID, _, _ := env.approvedNode(t, "hash-node")
	official := officialObjects(t)

	base := manifestJSON(t, map[string]any{
		"operations": []any{official["std.node.ping"]},
	})
	st, pe := env.svc.ManifestPut(ctx, nodeID, base)
	if pe != nil {
		t.Fatalf("ManifestPut: %v", pe)
	}
	op, _ := statusOf(st, "std.node.ping")
	if op.Status != store.NodeOpApproved {
		t.Fatalf("initial status = %s, want approved", op.Status)
	}
	oldHash := op.Hash
	if e := env.svc.CheckOperationExecution(ctx, nodeID, "std.node.ping", oldHash); e != nil {
		t.Fatalf("approved operation rejected: %v", e)
	}

	// The Node changes the definition of std.node.ping (different input schema).
	changed := map[string]any{}
	for k, v := range official["std.node.ping"] {
		changed[k] = v
	}
	changed["input_schema"] = map[string]any{"type": "object", "properties": map[string]any{"extra": map[string]any{"type": "string"}}}
	next := manifestJSON(t, map[string]any{"operations": []any{changed}})
	st2, pe := env.svc.ManifestPut(ctx, nodeID, next)
	if pe != nil {
		t.Fatalf("ManifestPut (changed): %v", pe)
	}
	got, _ := statusOf(st2, "std.node.ping")
	if got.Status != store.NodeOpPending {
		t.Errorf("status after hash change = %s, want pending", got.Status)
	}
	if got.Hash == oldHash {
		t.Fatalf("fixture error: definition hash did not change")
	}
	row, err := env.st.NodeOperationGet(ctx, nodeID, "std.node.ping")
	if err != nil {
		t.Fatalf("NodeOperationGet: %v", err)
	}
	if row.ApprovedHash != "" {
		t.Errorf("approved_hash = %q after hash change, want empty (NULL)", row.ApprovedHash)
	}
	// Running with the old approved_hash is NP_JOB502.
	e := env.svc.CheckOperationExecution(ctx, nodeID, "std.node.ping", oldHash)
	if e == nil || e.Code != "NP_JOB502" || e.Layer != errors.LayerApproval {
		t.Errorf("CheckOperationExecution(old hash) = %v, want NP_JOB502 layer approval", e)
	}
	// Re-sending the identical changed manifest keeps it pending (no
	// auto-approval after the pairing window).
	st3, pe := env.svc.ManifestPut(ctx, nodeID, next)
	if pe != nil {
		t.Fatalf("ManifestPut (repeat): %v", pe)
	}
	if g, _ := statusOf(st3, "std.node.ping"); g.Status != store.NodeOpPending {
		t.Errorf("status after repeat = %s, want pending", g.Status)
	}
	// A human approval binds approved_hash to the new declaration.
	if _, ae := env.svc.ApproveOperation(ctx, nodeID, "std.node.ping", "owner_test", true, ""); ae != nil {
		t.Fatalf("ApproveOperation: %v", ae)
	}
	if err := env.svc.CheckOperationExecution(ctx, nodeID, "std.node.ping", got.Hash); err != nil {
		t.Errorf("CheckOperationExecution(approved new hash) = %v, want nil", err)
	}
	if e := env.svc.CheckOperationExecution(ctx, nodeID, "std.node.ping", oldHash); e == nil || e.Code != "NP_JOB502" {
		t.Errorf("CheckOperationExecution(old hash after re-approval) = %v, want NP_JOB502", e)
	}
}

// TestRestartKeepsPendingAndAddsNoApprovalRecords covers: pending stays
// pending across a restart, and startup writes no approval records or audit
// entries.
func TestRestartKeepsPendingAndAddsNoApprovalRecords(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	nodeID, _, _ := env.approvedNode(t, "restart-node")
	official := officialObjects(t)
	devOp := map[string]any{"name": "dev.acme.echo", "input_schema": map[string]any{"type": "object", "properties": map[string]any{}}}
	body := manifestJSON(t, map[string]any{"operations": []any{official["std.node.ping"], devOp}})
	if _, pe := env.svc.ManifestPut(ctx, nodeID, body); pe != nil {
		t.Fatalf("ManifestPut: %v", pe)
	}
	before, err := env.st.NodeOperationList(ctx, nodeID)
	if err != nil {
		t.Fatalf("NodeOperationList: %v", err)
	}
	auditBefore, err := env.st.ListAuditLogs(ctx, 500)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}

	// Restart: a fresh nodes.Service over the same store (what cmd/suzumemcp
	// serve does at startup).
	opts := Options{Store: env.st, Clock: env.clock, KEK: env.kek, ServerKeys: env.keys}
	restarted, nerr := NewService(opts)
	if nerr != nil {
		t.Fatalf("NewService (restart): %v", nerr)
	}
	env.svc = restarted
	after, err := env.st.NodeOperationList(ctx, nodeID)
	if err != nil {
		t.Fatalf("NodeOperationList after restart: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("operation count changed across restart: %d -> %d", len(before), len(after))
	}
	for i := range before {
		b, a := before[i], after[i]
		if b.OpName != a.OpName || b.ApprovalStatus != a.ApprovalStatus || b.ApprovedHash != a.ApprovedHash ||
			b.ApprovedBy != a.ApprovedBy || b.ApprovedAt != a.ApprovedAt || b.UpdatedAt != a.UpdatedAt {
			t.Errorf("operation %s changed across restart: %+v -> %+v", b.OpName, b, a)
		}
	}
	pending, err := env.st.NodeOperationGet(ctx, nodeID, "dev.acme.echo")
	if err != nil || pending.ApprovalStatus != store.NodeOpPending || pending.ApprovedHash != "" {
		t.Errorf("dev.acme.echo after restart = %+v %v, want pending with no approved_hash", pending, err)
	}
	auditAfter, err := env.st.ListAuditLogs(ctx, 500)
	if err != nil {
		t.Fatalf("ListAuditLogs after restart: %v", err)
	}
	if len(auditAfter) != len(auditBefore) {
		t.Errorf("audit rows changed across restart: %d -> %d (startup must not write approval records)", len(auditBefore), len(auditAfter))
	}
}

// TestManifestValidationErrors checks the fail-closed validation before any
// approval decision.
func TestManifestValidationErrors(t *testing.T) {
	okOp := map[string]any{"name": "dev.acme.echo", "input_schema": map[string]any{"type": "object", "properties": map[string]any{}}}
	cases := []struct {
		name string
		body map[string]any
	}{
		{"invalid schema type", map[string]any{"operations": []any{map[string]any{"name": "dev.acme.bad", "input_schema": map[string]any{"type": "bogus"}}}}},
		{"missing input_schema", map[string]any{"operations": []any{map[string]any{"name": "dev.acme.noSchema"}}}},
		{"invalid operation name std", map[string]any{"operations": []any{map[string]any{"name": "std.read", "input_schema": map[string]any{"type": "object"}}}}},
		{"invalid operation name uppercase", map[string]any{"operations": []any{map[string]any{"name": "std.FS.Read", "input_schema": map[string]any{"type": "object"}}}}},
		{"x needs 4 segments", map[string]any{"operations": []any{map[string]any{"name": "x.acme.echo", "input_schema": map[string]any{"type": "object"}}}}},
		{"duplicate operation", map[string]any{"operations": []any{okOp, okOp}}},
		{"duplicate mount", map[string]any{
			"mounts": []any{
				map[string]any{"mount": "/c", "path_style": "windows", "case_sensitive": true, "access": "ro"},
				map[string]any{"mount": "/c", "path_style": "posix", "case_sensitive": true, "access": "rw"},
			},
			"operations": []any{okOp},
		}},
		{"bad mount pattern", map[string]any{
			"mounts":     []any{map[string]any{"mount": "c:", "path_style": "windows", "case_sensitive": true, "access": "rw"}},
			"operations": []any{okOp},
		}},
		{"invalid access", map[string]any{
			"mounts":     []any{map[string]any{"mount": "/c", "path_style": "windows", "case_sensitive": true, "access": "append"}},
			"operations": []any{okOp},
		}},
		{"doc hash mismatch", map[string]any{
			"operations": []any{okOp},
			"docs":       []any{map[string]any{"id": "overview", "content": "hello", "hash": "sha256:" + sha256HexString("hello!")}},
		}},
		{"bad feature key", map[string]any{"features": map[string]any{"nodot": true}, "operations": []any{okOp}}},
		{"bad limit", map[string]any{"limits": map[string]any{"content_max_bytes": 0}, "operations": []any{okOp}}},
		{"target mount not declared", map[string]any{
			"operations": []any{okOp},
			"targets":    []any{map[string]any{"id": "t1", "mounts": []string{"/nope"}}},
		}},
	}
	for _, tc := range cases {
		if _, e := ParseManifest(manifestJSON(t, tc.body)); e == nil || e.Code != "NP_TRN101" {
			t.Errorf("%s: ParseManifest = %v, want NP_TRN101", tc.name, e)
		}
	}
	// A valid manifest with a doc whose hash is the SHA-256 of the content.
	doc := "hello"
	sum := sha256.Sum256([]byte(doc))
	good := map[string]any{
		"operations": []any{okOp},
		"docs":       []any{map[string]any{"id": "overview", "content": doc, "hash": "sha256:" + hex.EncodeToString(sum[:])}},
		"targets":    []any{map[string]any{"id": "t1", "operations": []string{"std.node.*"}}},
	}
	if _, e := ParseManifest(manifestJSON(t, good)); e != nil {
		t.Errorf("valid manifest rejected: %v", e)
	}
}

// TestManifestHashIsJCSIndependentOfKeyOrder checks the JCS manifest_hash:
// re-ordered keys of the same object yield the same hash and are accepted.
func TestManifestHashIsJCSIndependentOfKeyOrder(t *testing.T) {
	a := []byte(`{"operations":[{"name":"dev.acme.echo","input_schema":{"type":"object","properties":{}}}],"features":{"std.input.overlay":true}}`)
	b := []byte(`{ "features": { "std.input.overlay": true },"operations":[ {"input_schema":{"properties":{},"type":"object"},"name":"dev.acme.echo"} ] }`)
	pa, e1 := ParseManifest(a)
	pb, e2 := ParseManifest(b)
	if e1 != nil || e2 != nil {
		t.Fatalf("ParseManifest: %v %v", e1, e2)
	}
	if pa.ManifestHash != pb.ManifestHash {
		t.Errorf("JCS manifest_hash differs by key order: %s vs %s", pa.ManifestHash, pb.ManifestHash)
	}
	if pa.Operations[0].Hash != pb.Operations[0].Hash {
		t.Errorf("operation_hash differs by key order: %s vs %s", pa.Operations[0].Hash, pb.Operations[0].Hash)
	}
	if !bytes.HasPrefix([]byte(pa.ManifestHash), []byte("sha256:")) {
		t.Errorf("manifest_hash = %q, want sha256: prefix", pa.ManifestHash)
	}
}

// TestManifestViewAndApprovals checks the Console view and the human
// operation/doc approval path.
func TestManifestViewAndApprovals(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx := context.Background()
	nodeID, _, _ := env.approvedNode(t, "view-node")
	devOp := map[string]any{"name": "dev.acme.echo", "input_schema": map[string]any{"type": "object", "properties": map[string]any{}}}
	docBody := "# Guide from node\n"
	sum := sha256.Sum256([]byte(docBody))
	body := manifestJSON(t, map[string]any{
		"mounts":     []any{map[string]any{"mount": "/c", "path_style": "windows", "case_sensitive": false, "access": "ro"}},
		"operations": []any{devOp},
		"docs":       []any{map[string]any{"id": "overview", "title": "Overview", "content": docBody, "hash": "sha256:" + hex.EncodeToString(sum[:])}},
	})
	if _, pe := env.svc.ManifestPut(ctx, nodeID, body); pe != nil {
		t.Fatalf("ManifestPut: %v", pe)
	}
	view, ve := env.svc.ManifestView(ctx, nodeID)
	if ve != nil {
		t.Fatalf("ManifestView: %v", ve)
	}
	if len(view.Operations) != 1 || view.Operations[0].Status != store.NodeOpPending || len(view.Docs) != 1 || view.Docs[0].Status != store.NodeOpPending {
		t.Fatalf("view = %+v", view)
	}
	if len(view.Mounts) != 1 || view.Mounts[0].Mount != "/c" || view.Mounts[0].PathStyle != "windows" {
		t.Errorf("mounts = %+v", view.Mounts)
	}
	opView, ae := env.svc.ApproveOperation(ctx, nodeID, "dev.acme.echo", "owner_test", true, "ok")
	if ae != nil {
		t.Fatalf("ApproveOperation: %v", ae)
	}
	if opView.Status != store.NodeOpApproved || opView.ApprovedHash != opView.Hash || opView.ApprovedBy != "owner_test" {
		t.Errorf("approved op view = %+v", opView)
	}
	decided, de := env.svc.ApproveDoc(ctx, nodeID, "overview", "", "owner_test", true)
	if de != nil {
		t.Fatalf("ApproveDoc: %v", de)
	}
	if decided.ApprovalStatus != store.NodeOpApproved || decided.Body != docBody || decided.Title != "Overview" {
		t.Errorf("approved doc = %+v", decided)
	}
	if _, e := env.svc.ApproveOperation(ctx, nodeID, "dev.acme.missing", "owner_test", true, ""); e == nil || e.Code != "CO_RES301" {
		t.Errorf("ApproveOperation(unknown) = %v, want CO_RES301", e)
	}
	if _, e := env.svc.ApproveDoc(ctx, nodeID, "missing", "", "owner_test", true); e == nil || e.Code != "CO_RES301" {
		t.Errorf("ApproveDoc(unknown) = %v, want CO_RES301", e)
	}
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
