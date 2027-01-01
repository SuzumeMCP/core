package nodev0

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

func devOpJSON(name string) map[string]any {
	return map[string]any{"name": name, "input_schema": map[string]any{"type": "object", "properties": map[string]any{}}}
}

// signedJSON sends a signed JSON request and returns the response.
func (e *testEnv) signedJSON(method, path string, body []byte, n nodeIdent) (*http.Response, []byte, *http.Request) {
	e.t.Helper()
	req := e.newReq(method, path, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	e.sign(req, body, "sig1", n.keyID, n.priv, nonce(e.t))
	resp, respBody := e.do(req)
	return resp, respBody, req
}

// TestManifestEndpointsOverHTTP covers GET/PUT /node/v0/manifest: signature
// required, JCS manifest_hash, approval statuses, schema validation before
// approval, and signed responses.
func TestManifestEndpointsOverHTTP(t *testing.T) {
	env := newTestEnv(t, nil)
	node := env.approvedNode("manifest-http")

	// GET before any declaration: 404 NP_TRN106, signed.
	resp, body, req := env.signedJSON(http.MethodGet, "/node/v0/manifest", nil, node)
	if resp.StatusCode != http.StatusNotFound || errCode(t, resp, body) != "NP_TRN106" {
		t.Fatalf("GET manifest (none) = %d %s, want 404 NP_TRN106", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// Unsigned GET is refused.
	req2 := env.newReq(http.MethodGet, "/node/v0/manifest", nil)
	resp, body = env.do(req2)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned GET manifest = %d %s, want 401", resp.StatusCode, body)
	}

	// PUT a manifest with a dev op, a mount and a doc.
	content := "# hello\n"
	sum := sha256.Sum256([]byte(content))
	hash := "sha256:" + hex.EncodeToString(sum[:])
	manifest := map[string]any{
		"mounts":     []any{map[string]any{"mount": "/c", "path_style": "windows", "case_sensitive": false, "access": "rw"}},
		"features":   map[string]any{"std.input.overlay": true},
		"limits":     map[string]any{"content_max_bytes": 1024},
		"operations": []any{devOpJSON("dev.acme.echo")},
		"docs":       []any{map[string]any{"id": "overview", "title": "Overview", "format": "markdown", "content": content, "hash": hash}},
	}
	manBody, _ := json.Marshal(manifest)
	resp, body, req = env.signedJSON(http.MethodPut, "/node/v0/manifest", manBody, node)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT manifest = %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)
	var st struct {
		ManifestHash string `json:"manifest_hash"`
		Operations   []struct {
			Name, Hash, Status string
		} `json:"operations"`
		Docs []struct {
			ID, Hash, Status string
		} `json:"docs"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("PUT manifest response: %v (%s)", err, body)
	}
	if !strings.HasPrefix(st.ManifestHash, "sha256:") || len(st.Operations) != 1 || st.Operations[0].Status != "pending" {
		t.Fatalf("PUT manifest status = %+v", st)
	}
	if len(st.Docs) != 1 || st.Docs[0].Status != "pending" || st.Docs[0].Hash != hash || st.Docs[0].ID != "overview" {
		t.Errorf("PUT manifest docs = %+v", st.Docs)
	}
	// GET returns the same status document.
	resp, body, req = env.signedJSON(http.MethodGet, "/node/v0/manifest", nil, node)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET manifest = %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)
	var got struct {
		ManifestHash string `json:"manifest_hash"`
		Operations   []struct {
			Name, Status string
		} `json:"operations"`
	}
	_ = json.Unmarshal(body, &got)
	if got.ManifestHash != st.ManifestHash || len(got.Operations) != 1 || got.Operations[0].Name != "dev.acme.echo" || got.Operations[0].Status != "pending" {
		t.Errorf("GET manifest = %+v, want same manifest_hash and pending op", got)
	}

	// Invalid manifest (bad schema type) is rejected before any approval.
	bad, _ := json.Marshal(map[string]any{"operations": []any{map[string]any{"name": "dev.acme.bad", "input_schema": map[string]any{"type": "nope"}}}})
	resp, body, _ = env.signedJSON(http.MethodPut, "/node/v0/manifest", bad, node)
	if resp.StatusCode != http.StatusBadRequest || errCode(t, resp, body) != "NP_TRN101" {
		t.Errorf("PUT invalid manifest = %d %s, want 400 NP_TRN101", resp.StatusCode, body)
	}
	// The rejected manifest changed nothing.
	ops, _ := env.st.NodeOperationList(context.Background(), node.nodeID)
	if len(ops) != 1 || ops[0].OpName != "dev.acme.echo" {
		t.Errorf("operations after rejected manifest = %+v", ops)
	}
}

// TestNodeRequestsOverHTTP covers POST/GET/DELETE /node/v0/requests.
func TestNodeRequestsOverHTTP(t *testing.T) {
	env := newTestEnv(t, nil)
	node := env.approvedNode("request-http")
	ctx := context.Background()

	approval := map[string]any{
		"request_key": "acp-42", "type": "approval", "title": "Run command?",
		"options": []any{
			map[string]any{"id": "ok", "kind": "allow_once", "label": "Allow once"},
			map[string]any{"id": "no", "kind": "reject_once", "label": "Reject"},
		},
		"timeout_sec": 120,
	}
	body, _ := json.Marshal(approval)
	resp, respBody, req := env.signedJSON(http.MethodPost, "/node/v0/requests", body, node)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /requests = %d %s", resp.StatusCode, respBody)
	}
	env.verifyResp(resp, respBody, req, nil)
	var created struct {
		RequestID string `json:"request_id"`
		State     string `json:"state"`
		ExpiresAt int64  `json:"expires_at"`
	}
	_ = json.Unmarshal(respBody, &created)
	if !strings.HasPrefix(created.RequestID, "nreq_") || created.State != "pending" {
		t.Fatalf("POST /requests response = %+v (%s)", created, respBody)
	}

	// Idempotent request_key with the same payload returns the same id.
	resp, respBody, _ = env.signedJSON(http.MethodPost, "/node/v0/requests", body, node)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("repeat POST /requests = %d %s", resp.StatusCode, respBody)
	}
	var repeat struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(respBody, &repeat)
	if repeat.RequestID != created.RequestID {
		t.Errorf("idempotent request_key returned %q, want %q", repeat.RequestID, created.RequestID)
	}
	// Same key with a different payload -> 409 NP_TRN107.
	approval["title"] = "Different?"
	diffBody, _ := json.Marshal(approval)
	resp, respBody, _ = env.signedJSON(http.MethodPost, "/node/v0/requests", diffBody, node)
	if resp.StatusCode != http.StatusConflict || errCode(t, resp, respBody) != "NP_TRN107" {
		t.Errorf("conflicting request_key = %d %s, want 409 NP_TRN107", resp.StatusCode, respBody)
	}

	// Validation: approval without a reject option; input with options.
	badApproval, _ := json.Marshal(map[string]any{"type": "approval", "options": []any{map[string]any{"id": "ok", "kind": "allow_once", "label": "Allow"}}})
	resp, respBody, _ = env.signedJSON(http.MethodPost, "/node/v0/requests", badApproval, node)
	if resp.StatusCode != http.StatusBadRequest || errCode(t, resp, respBody) != "NP_TRN101" {
		t.Errorf("approval without reject option = %d %s, want 400 NP_TRN101", resp.StatusCode, respBody)
	}
	badInput, _ := json.Marshal(map[string]any{"type": "input", "input_schema": map[string]any{"type": "object"}, "options": []any{}})
	resp, respBody, _ = env.signedJSON(http.MethodPost, "/node/v0/requests", badInput, node)
	if resp.StatusCode != http.StatusBadRequest || errCode(t, resp, respBody) != "NP_TRN101" {
		t.Errorf("input with options = %d %s, want 400 NP_TRN101", resp.StatusCode, respBody)
	}

	// GET while pending.
	resp, respBody, req = env.signedJSON(http.MethodGet, "/node/v0/requests/"+created.RequestID, nil, node)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /requests/{id} = %d %s", resp.StatusCode, respBody)
	}
	env.verifyResp(resp, respBody, req, nil)
	var st struct {
		State    string `json:"state"`
		OptionID string `json:"option_id"`
	}
	_ = json.Unmarshal(respBody, &st)
	if st.State != "pending" {
		t.Errorf("GET pending request state = %q", st.State)
	}

	// The Console decides approve with option "ok".
	if _, _, de := env.svc.DecideNodeRequest(ctx, created.RequestID, true, `{"option_id":"ok"}`, "owner_test"); de != nil {
		t.Fatalf("DecideNodeRequest: %v", de)
	}
	resp, respBody, _ = env.signedJSON(http.MethodGet, "/node/v0/requests/"+created.RequestID, nil, node)
	_ = json.Unmarshal(respBody, &st)
	if st.State != "resolved" || st.OptionID != "ok" {
		t.Errorf("GET resolved request = %s, want resolved/ok", respBody)
	}
	// Repeating GET returns the same terminal answer.
	resp, respBody, _ = env.signedJSON(http.MethodGet, "/node/v0/requests/"+created.RequestID, nil, node)
	_ = json.Unmarshal(respBody, &st)
	if st.State != "resolved" || st.OptionID != "ok" {
		t.Errorf("GET resolved request (repeat) = %s", respBody)
	}
	// DELETE on a terminal request is an idempotent 204 and does not reopen it.
	resp, respBody, _ = env.signedJSON(http.MethodDelete, "/node/v0/requests/"+created.RequestID, nil, node)
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE terminal request = %d %s, want 204", resp.StatusCode, respBody)
	}
	resp, respBody, _ = env.signedJSON(http.MethodGet, "/node/v0/requests/"+created.RequestID, nil, node)
	_ = json.Unmarshal(respBody, &st)
	if st.State != "resolved" {
		t.Errorf("DELETE changed a terminal request: %s", respBody)
	}

	// A second request is withdrawn while pending -> cancelled.
	approval["request_key"] = "acp-43"
	approval["title"] = "Second?"
	body2, _ := json.Marshal(approval)
	resp, respBody, _ = env.signedJSON(http.MethodPost, "/node/v0/requests", body2, node)
	var created2 struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(respBody, &created2)
	if resp.StatusCode != http.StatusCreated || created2.RequestID == "" {
		t.Fatalf("second POST /requests = %d %s", resp.StatusCode, respBody)
	}
	resp, respBody, _ = env.signedJSON(http.MethodDelete, "/node/v0/requests/"+created2.RequestID, nil, node)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE pending request = %d %s, want 204", resp.StatusCode, respBody)
	}
	resp, respBody, _ = env.signedJSON(http.MethodGet, "/node/v0/requests/"+created2.RequestID, nil, node)
	_ = json.Unmarshal(respBody, &st)
	if st.State != "cancelled" {
		t.Errorf("withdrawn request state = %s, want cancelled (%s)", st.State, respBody)
	}
	// Unknown request id -> 404 NP_TRN106.
	resp, respBody, _ = env.signedJSON(http.MethodGet, "/node/v0/requests/nreq_01MISSING000000000000000000", nil, node)
	if resp.StatusCode != http.StatusNotFound || errCode(t, resp, respBody) != "NP_TRN106" {
		t.Errorf("GET unknown request = %d %s, want 404 NP_TRN106", resp.StatusCode, respBody)
	}
	// Another node cannot see this node's request.
	other := env.approvedNode("request-http-other")
	resp, respBody, _ = env.signedJSON(http.MethodGet, "/node/v0/requests/"+created.RequestID, nil, other)
	if resp.StatusCode != http.StatusNotFound || errCode(t, resp, respBody) != "NP_TRN106" {
		t.Errorf("other node GET request = %d %s, want 404 NP_TRN106", resp.StatusCode, respBody)
	}
}

// TestNodeEventsOverHTTP covers POST /node/v0/events: batch limit, closed
// type enumeration, all-or-nothing validation and dedupe by event_id.
func TestNodeEventsOverHTTP(t *testing.T) {
	env := newTestEnv(t, nil)
	node := env.approvedNode("events-http")
	ctx := context.Background()

	batch := map[string]any{"events": []any{
		map[string]any{"event_id": "ev-1", "type": "state_changed", "data": map[string]any{"state": "idle"}},
		map[string]any{"event_id": "ev-2", "type": "log", "message": "hello"},
	}}
	body, _ := json.Marshal(batch)
	resp, respBody, req := env.signedJSON(http.MethodPost, "/node/v0/events", body, node)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("POST /events = %d %s, want 204", resp.StatusCode, respBody)
	}
	env.verifyResp(resp, respBody, req, nil)
	// Replay is idempotent (204, no duplicate rows).
	resp, respBody, _ = env.signedJSON(http.MethodPost, "/node/v0/events", body, node)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("repeat POST /events = %d %s, want 204", resp.StatusCode, respBody)
	}
	stored, err := env.st.NodeEventsList(ctx, node.nodeID, 100)
	if err != nil || len(stored) != 2 {
		t.Fatalf("stored events = %d %v, want 2", len(stored), err)
	}

	// One invalid event in the batch rejects the whole batch (all-or-nothing).
	badBatch, _ := json.Marshal(map[string]any{"events": []any{
		map[string]any{"event_id": "ev-3", "type": "log"},
		map[string]any{"event_id": "ev-4", "type": "bogus"},
	}})
	resp, respBody, _ = env.signedJSON(http.MethodPost, "/node/v0/events", badBatch, node)
	if resp.StatusCode != http.StatusBadRequest || errCode(t, resp, respBody) != "NP_TRN101" {
		t.Errorf("batch with an unknown type = %d %s, want 400 NP_TRN101", resp.StatusCode, respBody)
	}
	stored, _ = env.st.NodeEventsList(ctx, node.nodeID, 100)
	if len(stored) != 2 {
		t.Errorf("partial batch was stored: %d events", len(stored))
	}

	// More than 256 events is refused.
	many := make([]any, 257)
	for i := range many {
		many[i] = map[string]any{"event_id": "ev-many-" + string(rune('a'+i%26)) + "-" + atoi(i), "type": "log"}
	}
	manyBody, _ := json.Marshal(map[string]any{"events": many})
	resp, respBody, _ = env.signedJSON(http.MethodPost, "/node/v0/events", manyBody, node)
	if resp.StatusCode != http.StatusBadRequest || errCode(t, resp, respBody) != "NP_TRN101" {
		t.Errorf("257-event batch = %d %s, want 400 NP_TRN101", resp.StatusCode, respBody)
	}
	// Unsigned events are refused.
	req2 := env.newReq(http.MethodPost, "/node/v0/events", body)
	req2.Header.Set("Content-Type", "application/json")
	resp, respBody = env.do(req2)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unsigned POST /events = %d %s, want 401", resp.StatusCode, respBody)
	}
}

func atoi(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

var _ = snp.HeaderContentDigest
var _ = store.SignFree
