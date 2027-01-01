package httpapi

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "i/o timeout" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return true }

type plainNetError struct{}

func (plainNetError) Error() string   { return "connection reset" }
func (plainNetError) Timeout() bool   { return false }
func (plainNetError) Temporary() bool { return false }

var _ net.Error = timeoutNetError{}
var _ net.Error = plainNetError{}

func TestIsReceiveTimeout(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"eof", io.EOF, false},
		{"os deadline", os.ErrDeadlineExceeded, true},
		{"wrapped os deadline", fmt.Errorf("read body: %w", os.ErrDeadlineExceeded), true},
		{"context deadline", context.DeadlineExceeded, true},
		{"wrapped context deadline", fmt.Errorf("copy: %w", context.DeadlineExceeded), true},
		{"net timeout", timeoutNetError{}, true},
		{"wrapped net timeout", fmt.Errorf("read: %w", timeoutNetError{}), true},
		{"net non-timeout", plainNetError{}, false},
		{"context canceled", context.Canceled, false},
	}
	for _, tc := range cases {
		if got := IsReceiveTimeout(tc.err); got != tc.want {
			t.Errorf("%s: IsReceiveTimeout(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

// deadlineRecorder is a ResponseWriter that records the read deadlines set
// through http.ResponseController (SetReadDeadline).
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	mu       sync.Mutex
	deadline time.Time
	sets     int
}

func (d *deadlineRecorder) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.deadline = t
	d.sets++
	return nil
}

func (d *deadlineRecorder) lastDeadline() (time.Time, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.deadline, d.sets
}

func TestArmReceiveDeadline(t *testing.T) {
	// The middleware chain wraps the writer in responseRecorder; the
	// controller must still reach the underlying SetReadDeadline.
	dr := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	w := &responseRecorder{ResponseWriter: dr}
	r := httptest.NewRequest(http.MethodPut, "https://suzume.example/api/v0/uploads/up_1/parts/1", strings.NewReader("body"))

	const timeout = 80 * time.Millisecond
	before := time.Now()
	r2, finish := ArmReceiveDeadline(w, r, timeout)
	after := time.Now()

	dl, sets := dr.lastDeadline()
	if sets != 1 {
		t.Fatalf("SetReadDeadline calls = %d, want 1", sets)
	}
	if dl.Before(before.Add(timeout-10*time.Millisecond)) || dl.After(after.Add(timeout+10*time.Millisecond)) {
		t.Fatalf("read deadline = %v, want about now+%v", dl, timeout)
	}
	ctxDeadline, ok := r2.Context().Deadline()
	if !ok {
		t.Fatal("request context has no deadline")
	}
	if !ctxDeadline.Equal(dl) {
		t.Fatalf("context deadline = %v, want read deadline %v", ctxDeadline, dl)
	}
	if r2 == r {
		t.Fatal("returned request must carry the bounded context")
	}

	finish(false)
	dl, sets = dr.lastDeadline()
	if sets != 2 || !dl.IsZero() {
		t.Fatalf("after finish(false): deadline = %v (sets=%d), want cleared", dl, sets)
	}
	if r2.Context().Err() != context.Canceled {
		t.Fatalf("after finish(false): ctx.Err() = %v, want context.Canceled", r2.Context().Err())
	}

	// On timeout the expired read deadline stays armed (net/http then closes
	// the connection instead of draining a stalled body); the context is
	// still released.
	dr2 := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	w2 := &responseRecorder{ResponseWriter: dr2}
	r3, finish2 := ArmReceiveDeadline(w2, r, timeout)
	dl, _ = dr2.lastDeadline()
	finish2(true)
	dl2, sets2 := dr2.lastDeadline()
	if sets2 != 1 || !dl2.Equal(dl) {
		t.Fatalf("after finish(true): deadline = %v (sets=%d), want kept %v", dl2, sets2, dl)
	}
	if r3.Context().Err() != context.Canceled {
		t.Fatalf("after finish(true): ctx.Err() = %v, want context.Canceled", r3.Context().Err())
	}
}

func TestArmReceiveDeadlineDefaultsAndUnsupportedWriter(t *testing.T) {
	// A plain ResponseRecorder has no SetReadDeadline: arming must still
	// succeed through the context deadline alone.
	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPut, "https://suzume.example/x", nil)
	before := time.Now()
	r2, finish := ArmReceiveDeadline(rec, r, 0)
	defer finish(false)
	dl, ok := r2.Context().Deadline()
	if !ok {
		t.Fatal("request context has no deadline")
	}
	if dl.Before(before.Add(DefaultReceiveTimeout-5*time.Second)) || dl.After(time.Now().Add(DefaultReceiveTimeout+5*time.Second)) {
		t.Fatalf("default deadline = %v (after %v), want about now+%v", dl, before, DefaultReceiveTimeout)
	}
	if EffectiveReceiveTimeout(0) != DefaultReceiveTimeout || EffectiveReceiveTimeout(-1) != DefaultReceiveTimeout {
		t.Fatal("non-positive timeout must fall back to DefaultReceiveTimeout")
	}
	if EffectiveReceiveTimeout(time.Second) != time.Second {
		t.Fatal("positive timeout must be used as configured")
	}
}

// TestArmReceiveDeadlineRealServer exercises the controller against a real
// net/http connection: a fast body passes, and a body stalled past the
// deadline produces a read error that IsReceiveTimeout recognizes.
func TestArmReceiveDeadlineRealServer(t *testing.T) {
	const timeout = 80 * time.Millisecond
	errCh := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &responseRecorder{ResponseWriter: w}
		r, finish := ArmReceiveDeadline(rec, r, timeout)
		timedOut := false
		defer func() { finish(timedOut) }()
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			timedOut = true
			errCh <- err
			rec.WriteHeader(http.StatusRequestTimeout)
			return
		}
		rec.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/fast", "application/octet-stream", strings.NewReader("ok"))
	if err != nil {
		t.Fatalf("fast POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fast POST status = %d, want 200", resp.StatusCode)
	}

	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/slow", pr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.ContentLength = 1024 // declared body never arrives
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("slow POST: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("slow POST status = %d, want 408", resp.StatusCode)
	}
	select {
	case rerr := <-errCh:
		if !IsReceiveTimeout(rerr) {
			t.Fatalf("handler read error %v (%T) is not recognized as a receive timeout", rerr, rerr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("handler never observed the read timeout")
	}
}
