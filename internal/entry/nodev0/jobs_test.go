package nodev0

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// seedJobPrincipal creates an active AI principal whose grants allow every
// operation.
func (e *testEnv) seedJobPrincipal(id string) {
	e.t.Helper()
	ctx := context.Background()
	now := e.clock.Now().Unix()
	if err := e.st.CreatePrincipal(ctx, store.Principal{ID: id, Kind: "ai", Name: "助理_" + id, Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
		e.t.Fatalf("CreatePrincipal: %v", err)
	}
	rules := `[{"resource":"command.run","pattern":"*","effect":"allow"},{"resource":"node.operation","pattern":"*","effect":"allow"}]`
	if _, changed, err := e.st.PutPrincipalGrants(ctx, store.PrincipalGrants{PrincipalID: id, RulesJSON: rules, UpdatedAt: now}, `"1"`); err != nil || !changed {
		e.t.Fatalf("PutPrincipalGrants: changed=%v err=%v", changed, err)
	}
}

// declareOfficial puts a manifest declaring the official std operations that
// the one-shot pairing window auto-approves.
func (e *testEnv) declareOfficial(nodeID string) {
	e.t.Helper()
	ctx := context.Background()
	now := e.clock.Now().Unix()
	ops, err := snp.LoadOfficialOperations()
	if err != nil {
		e.t.Fatalf("LoadOfficialOperations: %v", err)
	}
	decl := func(name string) store.ManifestOperationDecl {
		o, ok := ops[name]
		if !ok {
			e.t.Fatalf("official op %s missing", name)
		}
		var def struct {
			Exclusive   *string         `json:"exclusive"`
			InputSchema json.RawMessage `json:"input_schema"`
		}
		if err := json.Unmarshal(o.Raw, &def); err != nil {
			e.t.Fatalf("parse official op %s: %v", name, err)
		}
		ex := ""
		if def.Exclusive != nil {
			ex = *def.Exclusive
		}
		return store.ManifestOperationDecl{OpName: name, OperationHash: o.Hash, OfficialHash: o.Hash, ExclusiveGroup: ex, InputSchemaJSON: string(def.InputSchema)}
	}
	if err := e.st.NodeManifestPut(ctx, store.ManifestPutParams{
		NodeID: nodeID, ManifestHash: "sha256:test", RawJSON: `{}`, DocsJSON: `{}`, Now: now,
		Operations: []store.ManifestOperationDecl{
			decl("std.shell.exec"), decl("std.desktop.screenshot"), decl("std.fs.read"), decl("std.fs.write"),
		},
	}); err != nil {
		e.t.Fatalf("NodeManifestPut: %v", err)
	}
}

func (e *testEnv) enqueue(in jobs.EnqueueInput) *jobs.EnqueueResult {
	e.t.Helper()
	res, err := e.jobs.Enqueue(context.Background(), in)
	if err != nil {
		e.t.Fatalf("Enqueue: %v", err)
	}
	return res
}

type jobsBatch struct {
	Jobs   []jobs.DeliveryJob `json:"jobs"`
	Cancel []string           `json:"cancel"`
}

// TestJobsHTTPDeliveryEventsAndResult covers the signed /node/v0/jobs routes
// end to end: delivery with delivery-time re-evaluation, cancellation list,
// ack, events gap 409 NP_JOB501 with last_seq, and result replay/conflict.
func TestJobsHTTPDeliveryEventsAndResult(t *testing.T) {
	env := newTestEnv(t, nil)
	node := env.approvedNode("jobs-http")
	env.seedJobPrincipal("ai_1")
	env.declareOfficial(node.nodeID)
	ctx := context.Background()

	res := env.enqueue(jobs.EnqueueInput{
		PrincipalID: "ai_1", NodeID: node.nodeID, Operation: "std.shell.exec",
		Args: json.RawMessage(`{"command":"dir","cwd":"C:/work"}`),
	})
	// GET /node/v0/jobs delivers the job.
	resp, body, req := env.signedJSON(http.MethodGet, "/node/v0/jobs", nil, node)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /jobs = %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)
	var batch jobsBatch
	if err := json.Unmarshal(body, &batch); err != nil {
		t.Fatalf("GET /jobs body: %v", err)
	}
	if len(batch.Jobs) != 1 || batch.Jobs[0].ID != res.Job.ID || batch.Jobs[0].Operation != "std.shell.exec" {
		t.Fatalf("delivered batch = %+v", batch)
	}

	// Ack the job: 204 signed.
	resp, body, req = env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/ack", []byte(`{"accepted":true}`), node)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ack = %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// Events gap: seq 2 first -> 409 NP_JOB501 carrying last_seq 0.
	resp, body, req = env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/events",
		[]byte(`{"events":[{"seq":2,"type":"output","stream":"stdout","encoding":"utf8","data":"x"}]}`), node)
	if resp.StatusCode != http.StatusConflict || errCode(t, resp, body) != "JOB501" {
		t.Fatalf("gap events = %d %s", resp.StatusCode, body)
	}
	var gapErr struct {
		Error struct {
			LastSeq *int64 `json:"last_seq"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &gapErr); err != nil || gapErr.Error.LastSeq == nil || *gapErr.Error.LastSeq != 0 {
		t.Fatalf("JOB501 envelope body = %s, want error.last_seq 0", body)
	}
	env.verifyResp(resp, body, req, nil)

	// seq 1 and 2 accepted.
	resp, body, req = env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/events",
		[]byte(`{"events":[{"seq":1,"type":"output","stream":"stdout","encoding":"utf8","data":"x"},{"seq":2,"type":"progress","current":1,"total":2}]}`), node)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events = %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)
	var evRes struct {
		LastSeq int64 `json:"last_seq"`
		Cancel  bool  `json:"cancel"`
	}
	if err := json.Unmarshal(body, &evRes); err != nil || evRes.LastSeq != 2 || evRes.Cancel {
		t.Fatalf("events response = %s", body)
	}

	// Result succeeded -> 204; replay -> 204; conflicting -> 409 NP_TRN107.
	resBody := []byte(`{"state":"succeeded","last_seq":2,"output":{"exit_code":0}}`)
	resp, body, req = env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/result", resBody, node)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("result = %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)
	if resp, body, _ = env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/result", resBody, node); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("result replay = %d %s", resp.StatusCode, body)
	}
	if resp, body, _ = env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/result", []byte(`{"state":"failed","last_seq":2,"error":{"code":"OPS708"}}`), node); resp.StatusCode != http.StatusConflict || errCode(t, resp, body) != "TRN107" {
		t.Fatalf("result conflict = %d %s", resp.StatusCode, body)
	}

	// A job enqueued before an emergency stop is cancelled at delivery: GET
	// /jobs answers 204 (empty) and the stored state is cancelled.
	res2 := env.enqueue(jobs.EnqueueInput{
		PrincipalID: "ai_1", NodeID: node.nodeID, Operation: "std.shell.exec",
		Args: json.RawMessage(`{"command":"whoami","cwd":"C:/work"}`),
	})
	if err := env.st.StopCreate(ctx, store.Stop{ID: "stop_node", Scope: store.StopScopeNode, TargetID: node.nodeID, CreatedAt: env.clock.Now().Unix(), CreatedBy: "owner"}); err != nil {
		t.Fatalf("StopCreate: %v", err)
	}
	resp, body, req = env.signedJSON(http.MethodGet, "/node/v0/jobs", nil, node)
	if resp.StatusCode != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("GET /jobs after stop = %d %s, want 204", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)
	jv, je := env.jobs.Job(ctx, res2.Job.ID)
	if je != nil || jv.State != jobs.StateCancelled || jv.ErrorCode != "NP_AUT207" {
		t.Fatalf("stopped job = %+v %v, want cancelled NP_AUT207", jv, je)
	}
	// The cancellation is reported in cancel[] on the next poll.
	resp, body, _ = env.signedJSON(http.MethodGet, "/node/v0/jobs", nil, node)
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /jobs poll = %d %s", resp.StatusCode, body)
	}
}

// TestJobsHTTPContent covers HEAD/PUT/GET /content through signed streaming
// requests: 202/204, 416 NP_DAT602 with Node-Offset, and 413 NP_TRN103 for a
// total over content_max_bytes.
func TestJobsHTTPContent(t *testing.T) {
	env := newTestEnv(t, nil)
	node := env.approvedNode("jobs-content")
	env.seedJobPrincipal("ai_1")
	env.declareOfficial(node.nodeID)
	ctx := context.Background()
	data := []byte("hello world!")
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	args := json.RawMessage(`{"path_mode":"native","path":"C:/f.bin","content":{"direction":"download","size":12,"sha256":"sha256:` + sha + `","mime_type":"application/octet-stream"}}`)
	res := env.enqueue(jobs.EnqueueInput{PrincipalID: "ai_1", NodeID: node.nodeID, Operation: "std.fs.read", Args: args})
	// Deliver and ack.
	resp, body, _ := env.signedJSON(http.MethodGet, "/node/v0/jobs", nil, node)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /jobs = %d %s", resp.StatusCode, body)
	}
	if resp, body, _ = env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/ack", []byte(`{"accepted":true}`), node); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ack = %d %s", resp.StatusCode, body)
	}
	// HEAD: Node-Offset 0.
	resp, body, req := env.signedJSON(http.MethodHead, "/node/v0/jobs/"+res.Job.ID+"/content", nil, node)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Node-Offset") != "0" {
		t.Fatalf("HEAD /content = %d Node-Offset=%q %s", resp.StatusCode, resp.Header.Get("Node-Offset"), body)
	}
	env.verifyResp(resp, body, req, nil)

	putChunk := func(rng string, chunk []byte) (*http.Response, []byte, *http.Request) {
		r := env.newReq(http.MethodPut, "/node/v0/jobs/"+res.Job.ID+"/content", chunk)
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("Node-Range", rng)
		env.sign(r, chunk, "sig1", node.keyID, node.priv, nonce(t))
		rs, b := env.do(r)
		return rs, b, r
	}
	// Chunk 0-5 -> 202.
	resp, body, req = putChunk("bytes 0-5/12", data[:6])
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("PUT chunk 1 = %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)
	// Gap chunk 8-11 -> 416 NP_DAT602 with Node-Offset 6.
	resp, body, req = putChunk("bytes 8-11/12", data[8:])
	if resp.StatusCode != http.StatusRequestedRangeNotSatisfiable || errCode(t, resp, body) != "DAT602" || resp.Header.Get("Node-Offset") != "6" {
		t.Fatalf("gap chunk = %d Node-Offset=%q %s", resp.StatusCode, resp.Header.Get("Node-Offset"), body)
	}
	env.verifyResp(resp, body, req, nil)
	// Final chunk 6-11 -> 204.
	resp, body, req = putChunk("bytes 6-11/12", data[6:])
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT final chunk = %d %s", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)
	// HEAD: Node-Offset 12.
	resp, _, _ = env.signedJSON(http.MethodHead, "/node/v0/jobs/"+res.Job.ID+"/content", nil, node)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Node-Offset") != "12" {
		t.Fatalf("HEAD after complete = %d Node-Offset=%q", resp.StatusCode, resp.Header.Get("Node-Offset"))
	}
	// GET without a range returns the whole 12-byte content.
	resp, body, req = env.signedJSON(http.MethodGet, "/node/v0/jobs/"+res.Job.ID+"/content", nil, node)
	if resp.StatusCode != http.StatusOK || string(body) != string(data) {
		t.Fatalf("GET /content = %d %q", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// content_max_bytes exceeded -> 413 NP_TRN103.
	now := env.clock.Now().Unix()
	if _, err := env.st.ConfigDocPut(ctx, "settings",
		`{"content_max_bytes":5,"events_max_bytes_per_job":1024,"max_events_per_job":100,"share_enabled":true,"share_max_hits":3,"share_ttl_sec":86400,"storage_max_bytes":1024,"screenshot_ttl_sec":86400,"screenshot_max_count":10,"audit_retention_sec":0}`,
		`"0"`, "owner", now); err != nil {
		t.Fatalf("ConfigDocPut settings: %v", err)
	}
	res2 := env.enqueue(jobs.EnqueueInput{PrincipalID: "ai_1", NodeID: node.nodeID, Operation: "std.fs.read", Args: args})
	if resp, body, _ = env.signedJSON(http.MethodGet, "/node/v0/jobs", nil, node); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /jobs 2 = %d %s", resp.StatusCode, body)
	}
	if resp, body, _ = env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res2.Job.ID+"/ack", []byte(`{"accepted":true}`), node); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ack 2 = %d %s", resp.StatusCode, body)
	}
	r := env.newReq(http.MethodPut, "/node/v0/jobs/"+res2.Job.ID+"/content", data[:6])
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("Node-Range", "bytes 0-5/12")
	env.sign(r, data[:6], "sig1", node.keyID, node.priv, nonce(t))
	resp, body = env.do(r)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || errCode(t, resp, body) != "TRN103" {
		t.Fatalf("content_max_bytes exceeded = %d %s", resp.StatusCode, body)
	}
}

// TestE5JobsHTTPUploadContentGet covers PR-E5: a std.fs.write job enqueued
// with a Server → Node payload (UploadContent) serves it from the signed
// GET /node/v0/jobs/{id}/content route; HEAD reports Node-Offset 0 because
// the Node is the receiving side of an upload-direction transfer.
func TestE5JobsHTTPUploadContentGet(t *testing.T) {
	env := newTestEnv(t, nil)
	node := env.approvedNode("jobs-e5-upload")
	env.seedJobPrincipal("ai_1")
	env.declareOfficial(node.nodeID)
	payload := []byte("hello upload\n")
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	args := []byte(`{"path_mode":"posix","mount":"/docs","path":"/out.txt","if_mode":"overwrite","content":{"direction":"upload","size":` + strconvItoa(len(payload)) + `,"sha256":"sha256:` + sha + `","mime_type":"text/plain; charset=utf-8"}}`)
	res := env.enqueue(jobs.EnqueueInput{
		PrincipalID: "ai_1", NodeID: node.nodeID, Operation: "std.fs.write", Args: args, UploadContent: &payload,
	})
	if resp, body, _ := env.signedJSON(http.MethodGet, "/node/v0/jobs", nil, node); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /jobs = %d %s", resp.StatusCode, body)
	}
	if resp, body, _ := env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/ack", []byte(`{"accepted":true}`), node); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ack = %d %s", resp.StatusCode, body)
	}
	// HEAD: upload direction reports Node-Offset 0 (the Node has not received it yet).
	resp, body, req := env.signedJSON(http.MethodHead, "/node/v0/jobs/"+res.Job.ID+"/content", nil, node)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Node-Offset") != "0" {
		t.Fatalf("HEAD /content = %d Node-Offset=%q %s", resp.StatusCode, resp.Header.Get("Node-Offset"), body)
	}
	env.verifyResp(resp, body, req, nil)
	// GET returns the staged payload and the signed response verifies.
	resp, body, req = env.signedJSON(http.MethodGet, "/node/v0/jobs/"+res.Job.ID+"/content", nil, node)
	if resp.StatusCode != http.StatusOK || string(body) != string(payload) {
		t.Fatalf("GET /content = %d %q, want %q", resp.StatusCode, body, payload)
	}
	env.verifyResp(resp, body, req, nil)
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// TestJobsHTTPLive covers POST /live through signed requests: 204 per frame,
// token-bucket 429 NP_SYS801 with Retry-After: 0 at fps=10, and recovery
// after 100 ms.
func TestJobsHTTPLive(t *testing.T) {
	env := newTestEnv(t, nil)
	node := env.approvedNode("jobs-live")
	env.seedJobPrincipal("ai_1")
	env.declareOfficial(node.nodeID)
	ten := 10
	res := env.enqueue(jobs.EnqueueInput{
		PrincipalID: "ai_1", NodeID: node.nodeID, Operation: "std.desktop.screenshot",
		Args: json.RawMessage(`{"live":true,"screen":"screen:all"}`), Live: true, FPS: &ten,
	})
	resp, body, _ := env.signedJSON(http.MethodGet, "/node/v0/jobs", nil, node)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /jobs = %d %s", resp.StatusCode, body)
	}
	var batch jobsBatch
	_ = json.Unmarshal(body, &batch)
	if len(batch.Jobs) != 1 || !batch.Jobs[0].Live || batch.Jobs[0].LiveOptions == nil || batch.Jobs[0].LiveOptions.FPS != 10 {
		t.Fatalf("live delivery = %+v", batch)
	}
	if resp, body, _ = env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/ack", []byte(`{"accepted":true}`), node); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ack = %d %s", resp.StatusCode, body)
	}
	meta := base64.RawURLEncoding.EncodeToString([]byte(`{"capture_id":"cap1","width":640,"height":480,"actual_capture_mode":"wgc"}`))
	postFrame := func(seq int, metaVal string) (*http.Response, []byte, *http.Request) {
		frame := []byte{0x89, 'P', 'N', 'G', 1, 2, 3}
		r := env.newReq(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/live", frame)
		r.Header.Set("Content-Type", "image/png")
		r.Header.Set("Node-Frame-Seq", itoa(seq))
		if metaVal != "" {
			r.Header.Set("Node-Frame-Meta", metaVal)
		}
		env.sign(r, frame, "sig1", node.keyID, node.priv, nonce(t))
		rs, b := env.do(r)
		return rs, b, r
	}
	// Missing Node-Frame-Meta -> 400 NP_TRN101.
	if resp, body, _ := postFrame(1, ""); resp.StatusCode != http.StatusBadRequest || errCode(t, resp, body) != "TRN101" {
		t.Fatalf("frame without meta = %d %s", resp.StatusCode, body)
	}
	for i := 1; i <= 10; i++ {
		resp, body, req := postFrame(i, meta)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("frame %d = %d %s", i, resp.StatusCode, body)
		}
		env.verifyResp(resp, body, req, nil)
	}
	// 11th frame within the same second -> 429 NP_SYS801 with Retry-After: 0.
	resp, body, req := postFrame(11, meta)
	if resp.StatusCode != http.StatusTooManyRequests || errCode(t, resp, body) != "SYS801" {
		t.Fatalf("11th frame = %d %s", resp.StatusCode, body)
	}
	if ra := resp.Header.Get("Retry-After"); !strings.HasPrefix(ra, "0") {
		t.Fatalf("Retry-After = %q, want 0", ra)
	}
	env.verifyResp(resp, body, req, nil)
	// After 100 ms the next token is available.
	env.clock.Advance(100 * time.Millisecond)
	if resp, body, _ := postFrame(11, meta); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("frame 11 after 100ms = %d %s", resp.StatusCode, body)
	}
	// Duplicate seq is silently dropped with 204.
	if resp, body, _ := postFrame(11, meta); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("duplicate frame = %d %s", resp.StatusCode, body)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	pos := len(b)
	neg := i < 0
	if neg {
		i = -i
	}
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		b[pos] = '-'
	}
	return string(b[pos:])
}
