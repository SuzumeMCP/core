package nodev0

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/jobs"
)

// stalledSignedReq builds a properly signed request whose body is an io.Pipe
// that never delivers a byte: the client sends the headers (declaring the full
// Content-Length) and then stalls, so the server's receive read deadline fires.
func (e *testEnv) stalledSignedReq(method, path string, body []byte, headers map[string]string, node nodeIdent) *http.Request {
	e.t.Helper()
	pr, pw := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	e.t.Cleanup(cancel)
	e.t.Cleanup(func() { _ = pw.Close() })
	req, err := http.NewRequestWithContext(ctx, method, e.srv.URL+path, pr)
	if err != nil {
		e.t.Fatal(err)
	}
	req.ContentLength = int64(len(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	e.sign(req, body, "sig1", node.keyID, node.priv, nonce(e.t))
	return req
}

// assertReceiveTimeout checks a receive-timeout response: HTTP 408 with
// TRN102 (retryable) in the SNP v0.2.0 §11 error envelope and a valid
// server_key response signature bound to the request signature.
func (e *testEnv) assertReceiveTimeout(resp *http.Response, body []byte, req *http.Request, start time.Time, timeout time.Duration) {
	e.t.Helper()
	if resp.StatusCode != http.StatusRequestTimeout {
		e.t.Fatalf("%s %s = %d %s, want 408 TRN102", req.Method, req.URL.Path, resp.StatusCode, body)
	}
	var env struct {
		Error *struct {
			Code      string `json:"code"`
			Name      string `json:"name"`
			Retryable bool   `json:"retryable"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		e.t.Fatalf("error body is not JSON: %s", body)
	}
	if env.Error == nil || env.Error.Code != "TRN102" || env.Error.Name != "REQUEST_TIMEOUT" || !env.Error.Retryable {
		e.t.Fatalf("timeout error = %+v (%s), want TRN102 REQUEST_TIMEOUT retryable", env.Error, body)
	}
	if elapsed := time.Since(start); elapsed < timeout/2 {
		e.t.Fatalf("%s %s answered 408 after %v, before the %v receive deadline", req.Method, req.URL.Path, elapsed, timeout)
	}
	e.verifyResp(resp, body, req, nil)
}

// TestJobsHTTPContentReceiveTimeout covers PUT /node/v0/jobs/{id}/content: a
// chunk body stalled past the receive read deadline answers a signed 408
// NP_TRN102.
func TestJobsHTTPContentReceiveTimeout(t *testing.T) {
	const timeout = 150 * time.Millisecond
	env := newTestEnvOpts(t, nil, timeout)
	node := env.approvedNode("content-timeout")
	chunk := []byte("chunk that never arrives")
	req := env.stalledSignedReq(http.MethodPut, "/node/v0/jobs/job_d4_timeout/content", chunk, map[string]string{
		"Content-Type": "application/octet-stream",
		"Node-Range":   "bytes 0-11/12",
	}, node)
	start := time.Now()
	resp, body := env.do(req)
	env.assertReceiveTimeout(resp, body, req, start, timeout)
}

// TestJobsHTTPLiveReceiveTimeout covers POST /node/v0/jobs/{id}/live: a live
// frame body stalled past the receive read deadline answers a signed 408
// NP_TRN102.
func TestJobsHTTPLiveReceiveTimeout(t *testing.T) {
	const timeout = 150 * time.Millisecond
	env := newTestEnvOpts(t, nil, timeout)
	node := env.approvedNode("live-timeout")
	frame := []byte{0x89, 'P', 'N', 'G', 1, 2, 3}
	meta := base64.RawURLEncoding.EncodeToString([]byte(`{"capture_id":"cap1","width":640,"height":480,"actual_capture_mode":"wgc"}`))
	req := env.stalledSignedReq(http.MethodPost, "/node/v0/jobs/job_d4_timeout/live", frame, map[string]string{
		"Content-Type":    "image/png",
		"Node-Frame-Seq":  "1",
		"Node-Frame-Meta": meta,
	}, node)
	start := time.Now()
	resp, body := env.do(req)
	env.assertReceiveTimeout(resp, body, req, start, timeout)
}

// TestJobsHTTPReceiveFastPathWithInjectedTimeout confirms a fast /content
// chunk and /live frame still succeed when a (generous) receive timeout is
// injected: the deadline is disarmed after the body arrives and the 408 path
// never triggers on a normal upload.
func TestJobsHTTPReceiveFastPathWithInjectedTimeout(t *testing.T) {
	env := newTestEnvOpts(t, nil, 5*time.Second)
	node := env.approvedNode("receive-fast")
	env.seedJobPrincipal("ai_1")
	env.declareOfficial(node.nodeID)

	// Content: download job, deliver, ack, then PUT a fast chunk.
	data := []byte("hello world!")
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	args := json.RawMessage(`{"path_mode":"native","path":"C:/f.bin","content":{"direction":"download","size":12,"sha256":"sha256:` + sha + `","mime_type":"application/octet-stream"}}`)
	res := env.enqueue(jobs.EnqueueInput{PrincipalID: "ai_1", NodeID: node.nodeID, Operation: "std.fs.read", Args: args})
	if resp, body, _ := env.signedJSON(http.MethodGet, "/node/v0/jobs", nil, node); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /jobs = %d %s", resp.StatusCode, body)
	}
	if resp, body, _ := env.signedJSON(http.MethodPost, "/node/v0/jobs/"+res.Job.ID+"/ack", []byte(`{"accepted":true}`), node); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ack = %d %s", resp.StatusCode, body)
	}
	req := env.newReq(http.MethodPut, "/node/v0/jobs/"+res.Job.ID+"/content", data[:6])
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Node-Range", "bytes 0-5/12")
	env.sign(req, data[:6], "sig1", node.keyID, node.priv, nonce(t))
	resp, body := env.do(req)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("fast PUT /content = %d %s, want 202", resp.StatusCode, body)
	}
	env.verifyResp(resp, body, req, nil)

	// Live: live job, deliver, ack, then POST one fast frame.
	ten := 10
	liveRes := env.enqueue(jobs.EnqueueInput{
		PrincipalID: "ai_1", NodeID: node.nodeID, Operation: "std.desktop.screenshot",
		Args: json.RawMessage(`{"live":true,"screen":"screen:all"}`), Live: true, FPS: &ten,
	})
	if resp, body, _ := env.signedJSON(http.MethodGet, "/node/v0/jobs", nil, node); resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /jobs (live) = %d %s", resp.StatusCode, body)
	}
	if resp, body, _ := env.signedJSON(http.MethodPost, "/node/v0/jobs/"+liveRes.Job.ID+"/ack", []byte(`{"accepted":true}`), node); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("ack (live) = %d %s", resp.StatusCode, body)
	}
	frame := []byte{0x89, 'P', 'N', 'G', 1, 2, 3}
	meta := base64.RawURLEncoding.EncodeToString([]byte(`{"capture_id":"cap1","width":640,"height":480,"actual_capture_mode":"wgc"}`))
	lreq := env.newReq(http.MethodPost, "/node/v0/jobs/"+liveRes.Job.ID+"/live", frame)
	lreq.Header.Set("Content-Type", "image/png")
	lreq.Header.Set("Node-Frame-Seq", "1")
	lreq.Header.Set("Node-Frame-Meta", meta)
	env.sign(lreq, frame, "sig1", node.keyID, node.priv, nonce(t))
	lresp, lbody := env.do(lreq)
	if lresp.StatusCode != http.StatusNoContent {
		t.Fatalf("fast POST /live = %d %s, want 204", lresp.StatusCode, lbody)
	}
	env.verifyResp(lresp, lbody, lreq, nil)
}
