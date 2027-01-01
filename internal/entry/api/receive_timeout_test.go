package apientry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/httpapi"
)

// timeoutErrReader blocks for delay and then fails with err, simulating a
// stalled part body whose read hits the receive deadline.
type timeoutErrReader struct {
	delay time.Duration
	err   error
}

func (r *timeoutErrReader) Read(p []byte) (int, error) {
	time.Sleep(r.delay)
	return 0, r.err
}

type apiTimeoutNetError struct{}

func (apiTimeoutNetError) Error() string   { return "i/o timeout" }
func (apiTimeoutNetError) Timeout() bool   { return true }
func (apiTimeoutNetError) Temporary() bool { return true }

var _ net.Error = apiTimeoutNetError{}

func (e *apiEnv) doWithReceiveTimeout(timeout time.Duration, method, path, token string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	router := httpapi.NewRouter(httpapi.Options{Config: e.cfg, Clock: e.clock})
	if err := Register(router, Options{Config: e.cfg, Clock: e.clock, Core: e.app, ReceiveTimeout: timeout}); err != nil {
		e.t.Fatalf("Register: %v", err)
	}
	req := httptest.NewRequest(method, "https://suzume.example"+path, body)
	req.Host = "suzume.example"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	router.Handler().ServeHTTP(rec, req)
	return rec
}

func (e *apiEnv) createUpload(declared int) string {
	e.t.Helper()
	rec := e.do(nil, http.MethodPost, PathUploads, e.tok,
		[]byte(fmt.Sprintf(`{"declared_size":%d}`, declared)),
		map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("create upload = %d %s", rec.Code, rec.Body.String())
	}
	var up struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &up); err != nil || up.ID == "" {
		e.t.Fatalf("create upload body = %s (%v)", rec.Body.String(), err)
	}
	return up.ID
}

// TestAPIUploadPartReceiveTimeout covers PUT /api/v0/uploads/{id}/parts/{n}:
// a part body whose read fails with a deadline error answers 408 NP_TRN102,
// the session is not advanced, and a fast retry with the same injected
// timeout still uploads and completes normally.
func TestAPIUploadPartReceiveTimeout(t *testing.T) {
	e := newAPIEnv(t)
	cases := []struct {
		name string
		err  error
	}{
		{"os.ErrDeadlineExceeded", os.ErrDeadlineExceeded},
		{"context.DeadlineExceeded", context.DeadlineExceeded},
		{"net.Error timeout", apiTimeoutNetError{}},
		{"wrapped os.ErrDeadlineExceeded", fmt.Errorf("read part body: %w", os.ErrDeadlineExceeded)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := e.createUpload(5)
			rec := e.doWithReceiveTimeout(5*time.Second, http.MethodPut, "/api/v0/uploads/"+id+"/parts/1", e.tok,
				&timeoutErrReader{delay: 10 * time.Millisecond, err: tc.err}, nil)
			if rec.Code != http.StatusRequestTimeout || apiErrorCode(t, rec.Body.Bytes()) != "NP_TRN102" {
				t.Fatalf("stalled part = %d %s, want 408 NP_TRN102", rec.Code, rec.Body.String())
			}
			var werr struct {
				Code       string `json:"code"`
				HTTPStatus int    `json:"http_status"`
				Retryable  bool   `json:"retryable"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &werr); err != nil {
				t.Fatalf("error body is not JSON: %v", err)
			}
			if werr.Code != "NP_TRN102" || werr.HTTPStatus != http.StatusRequestTimeout || !werr.Retryable {
				t.Fatalf("timeout error = %+v, want NP_TRN102 408 retryable", werr)
			}
			// The timed-out part did not advance the session: part 1 can be
			// retried with a fast body and the upload then completes.
			rec = e.doWithReceiveTimeout(5*time.Second, http.MethodPut, "/api/v0/uploads/"+id+"/parts/1", e.tok,
				bytes.NewReader([]byte("hello")), nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("fast part retry = %d %s, want 200", rec.Code, rec.Body.String())
			}
			rec = e.doWithReceiveTimeout(5*time.Second, http.MethodPost, "/api/v0/uploads/"+id+"/complete", e.tok, nil, nil)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"completed"`) {
				t.Fatalf("complete = %d %s, want status completed", rec.Code, rec.Body.String())
			}
		})
	}
}

// TestAPIUploadPartFastWithShortTimeout confirms a fast part upload still
// succeeds when the handler is configured with a receive timeout.
func TestAPIUploadPartFastWithShortTimeout(t *testing.T) {
	e := newAPIEnv(t)
	id := e.createUpload(5)
	rec := e.doWithReceiveTimeout(2*time.Second, http.MethodPut, "/api/v0/uploads/"+id+"/parts/1", e.tok,
		bytes.NewReader([]byte("hello")), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("fast part = %d %s, want 200", rec.Code, rec.Body.String())
	}
	rec = e.doWithReceiveTimeout(2*time.Second, http.MethodPost, "/api/v0/uploads/"+id+"/complete", e.tok, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("complete = %d %s, want 200", rec.Code, rec.Body.String())
	}
}
