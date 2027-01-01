package consoleentry

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/board"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/events"
)

// sseWriter is a concurrency-safe streaming ResponseWriter for the SSE tests:
// the handler runs in its own goroutine while the test reads what was flushed.
type sseWriter struct {
	mu     sync.Mutex
	header http.Header
	code   int
	buf    bytes.Buffer
	ready  chan struct{}
	once   sync.Once
}

func newSSEWriter() *sseWriter {
	return &sseWriter{header: http.Header{}, ready: make(chan struct{})}
}

// waitHeader waits until the handler called WriteHeader (or the timeout
// elapsed); after it returns true the header map is safe to read.
func (w *sseWriter) waitHeader(timeout time.Duration) bool {
	select {
	case <-w.ready:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (w *sseWriter) Header() http.Header { return w.header }

func (w *sseWriter) WriteHeader(code int) {
	w.mu.Lock()
	if w.code == 0 {
		w.code = code
	}
	w.mu.Unlock()
	w.once.Do(func() { close(w.ready) })
}

func (w *sseWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// Flush implements http.Flusher (the bytes are already visible in buf).
func (w *sseWriter) Flush() {}

func (w *sseWriter) status() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.code == 0 {
		return http.StatusOK
	}
	return w.code
}

func (w *sseWriter) text() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// startSSE starts a streaming GET /console/v0/events against the router with
// the same client binding (RemoteAddr / User-Agent) as e.do.
func (e *consoleEnv) startSSE(ctx context.Context, ls *loginState, path string, extra map[string]string) (*sseWriter, func()) {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, testOrigin+path, nil).WithContext(ctx)
	req.RemoteAddr = "192.0.2.10:4321"
	req.Header.Set("User-Agent", testUA)
	req.AddCookie(ls.cookie)
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	w := newSSEWriter()
	done := make(chan struct{})
	go func() {
		e.router.ServeHTTP(w, req)
		close(done)
	}()
	return w, func() {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

// waitForSSEText polls the recorded stream until it contains want (or fails).
func waitForSSEText(t *testing.T, w *sseWriter, want string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		txt := w.text()
		if strings.Contains(txt, want) {
			return txt
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %q in SSE stream; got %q", want, txt)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// sseEventBlock returns the SSE event block (id/event/data lines) for seq.
func sseEventBlock(stream string, seq string) string {
	for _, block := range strings.Split(stream, "\n\n") {
		if strings.Contains(block, "id: "+seq+"\n") || strings.HasSuffix(block, "id: "+seq) || strings.Contains(block, "id: "+seq+"\r") {
			return block
		}
	}
	return ""
}

// TestConsoleEventsSSEOnlyAndChallenge covers the acceptance criteria:
// /console/v0/events speaks SSE only (an Upgrade: websocket request never
// gets 101), a fresh connection issues a reconnect challenge, and a reconnect
// with Last-Event-ID requires that single-use challenge (CO_SSE201 on
// missing, mismatched, reused or expired).
func TestConsoleEventsSSEOnlyAndChallenge(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()
	ctx := context.Background()

	// 1) WebSocket upgrade is refused with a JSON error, never 101.
	rec := e.do(http.MethodGet, PathConsoleEvents, "", header{
		"Connection": "Upgrade", "Upgrade": "websocket",
		"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
	}, ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != "SV_REQ101" {
		t.Fatalf("websocket upgrade = %d %s, want 400 SV_REQ101", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Sec-WebSocket-Accept") != "" {
		t.Fatalf("websocket upgrade was accepted")
	}

	// 2) Fresh SSE connection: 200 text/event-stream + challenge header; an
	// event committed later is delivered as id/event/data lines.
	ctx1, cancel1 := context.WithCancel(ctx)
	w1, wait1 := e.startSSE(ctx1, ls, PathConsoleEvents, nil)
	// Wait for the stream headers to arrive.
	if !w1.waitHeader(2 * time.Second) {
		t.Fatalf("SSE response did not start (status %d)", w1.status())
	}
	if w1.status() != http.StatusOK {
		t.Fatalf("SSE status = %d", w1.status())
	}
	if ct := w1.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("SSE Content-Type = %q", ct)
	}
	challenge1 := w1.Header().Get("X-Suzume-SSE-Challenge")
	// Publish a board.updated event through the domain.
	if _, e2 := e.board.ConsoleCreateThread(ctx, testAdminID, board.CreateThreadInput{Title: "sse-thread"}); e2 != nil {
		t.Fatalf("ConsoleCreateThread: %v", e2)
	}
	txt := waitForSSEText(t, w1, "event: board.updated", 3*time.Second)
	block := sseEventBlock(txt, "1")
	if block == "" || !strings.Contains(block, "event: board.updated") || !strings.Contains(block, `"thread.created"`) {
		t.Fatalf("SSE event block = %q (stream %q)", block, txt)
	}
	cancel1()
	wait1()

	// 3) Reconnect without challenge -> 401 CO_SSE201.
	rec = e.do(http.MethodGet, PathConsoleEvents, "", header{"Last-Event-ID": "1"}, ls.cookie)
	if rec.Code != http.StatusUnauthorized || errorCodeFrom(t, rec.Body.String()) != "CO_SSE201" {
		t.Fatalf("reconnect without challenge = %d %s, want 401 CO_SSE201", rec.Code, rec.Body.String())
	}
	// 4) Reconnect with a bogus challenge -> 401 CO_SSE201.
	rec = e.do(http.MethodGet, PathConsoleEvents+"?challenge=ssec_bogus", "", header{"Last-Event-ID": "1"}, ls.cookie)
	if rec.Code != http.StatusUnauthorized || errorCodeFrom(t, rec.Body.String()) != "CO_SSE201" {
		t.Fatalf("bogus challenge = %d %s, want 401 CO_SSE201", rec.Code, rec.Body.String())
	}
	// 5) Reconnect with the issued challenge succeeds (Last-Event-ID resumes
	// after seq 1 and receives the next event).
	ctx2, cancel2 := context.WithCancel(ctx)
	w2, wait2 := e.startSSE(ctx2, ls, PathConsoleEvents+"?challenge="+challenge1, map[string]string{"Last-Event-ID": "1"})
	if !w2.waitHeader(2 * time.Second) {
		t.Fatalf("valid reconnect did not start")
	}
	if w2.status() != http.StatusOK {
		t.Fatalf("valid reconnect status = %d text=%q", w2.status(), w2.text())
	}
	if _, e2 := e.board.ConsoleCreateThread(ctx, testAdminID, board.CreateThreadInput{Title: "sse-thread-2"}); e2 != nil {
		t.Fatalf("ConsoleCreateThread 2: %v", e2)
	}
	txt2 := waitForSSEText(t, w2, "event: board.updated", 3*time.Second)
	if strings.Contains(sseEventBlock(txt2, "1"), "board.updated") {
		t.Fatalf("resumed stream replayed seq 1: %q", txt2)
	}
	if blk := sseEventBlock(txt2, "2"); blk == "" || !strings.Contains(blk, "sse-thread-2") {
		t.Fatalf("resumed stream missing seq 2: %q", txt2)
	}
	cancel2()
	wait2()

	// Reusing challenge1 again -> 401 CO_SSE201 (single use).
	rec = e.do(http.MethodGet, PathConsoleEvents+"?challenge="+challenge1, "", header{"Last-Event-ID": "2"}, ls.cookie)
	if rec.Code != http.StatusUnauthorized || errorCodeFrom(t, rec.Body.String()) != "CO_SSE201" {
		t.Fatalf("reused challenge = %d %s, want 401 CO_SSE201", rec.Code, rec.Body.String())
	}

	// 6) Expired challenge -> 401 CO_SSE201 (TTL 60 s on the service clock).
	ctx3, cancel3 := context.WithCancel(ctx)
	w3, wait3 := e.startSSE(ctx3, ls, PathConsoleEvents, nil)
	if !w3.waitHeader(2 * time.Second) {
		t.Fatalf("SSE connect for expiry did not start")
	}
	challengeExp := w3.Header().Get("X-Suzume-SSE-Challenge")
	cancel3()
	wait3()
	if challengeExp == "" {
		t.Fatalf("challenge for expiry test missing")
	}
	e.clock.Advance(time.Duration(events.ChallengeTTLSec+1) * time.Second)
	rec = e.do(http.MethodGet, PathConsoleEvents, "", header{
		"Last-Event-ID": "2", "Last-Event-Challenge": challengeExp,
	}, ls.cookie)
	if rec.Code != http.StatusUnauthorized || errorCodeFrom(t, rec.Body.String()) != "CO_SSE201" {
		t.Fatalf("expired challenge = %d %s, want 401 CO_SSE201", rec.Code, rec.Body.String())
	}
}

func TestConsoleBoardMailSchemaAndAggregates(t *testing.T) {
	e := newAdminEnv(t)
	ls, secret := e.login()
	ctx := context.Background()

	// Seed a thread with an initial post and a mail through the domain.
	th, e2 := e.board.ConsoleCreateThread(ctx, testAdminID, board.CreateThreadInput{Title: "console thread", Body: "initial post"})
	if e2 != nil {
		t.Fatalf("ConsoleCreateThread: %v", e2)
	}
	mail, e2 := e.board.ConsoleSendMail(ctx, testAdminID, board.SendMailInput{
		To: []string{testAdminID}, Subject: "console mail", Body: "hello",
	})
	if e2 != nil {
		t.Fatalf("ConsoleSendMail: %v", e2)
	}

	// GET /console/v0/board/threads
	rec := e.do(http.MethodGet, PathBoardThreads, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), th.ID) {
		t.Fatalf("GET board threads = %d %s", rec.Code, rec.Body.String())
	}
	// GET /console/v0/board/threads/{id}
	rec = e.do(http.MethodGet, "/console/v0/board/threads/"+th.ID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET board thread = %d %s", rec.Code, rec.Body.String())
	}
	detail := decodeBody(t, rec)
	posts, _ := detail["posts"].([]any)
	if len(posts) != 1 {
		t.Fatalf("thread detail posts = %v", detail["posts"])
	}
	postID, _ := posts[0].(map[string]any)["id"].(string)
	// PUT /console/v0/board/threads/{id} (pin)
	rec = e.do(http.MethodPut, "/console/v0/board/threads/"+th.ID, `{"pinned":true}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["pinned_at"] == nil {
		t.Fatalf("PUT board thread = %d %s", rec.Code, rec.Body.String())
	}
	// PUT with an unknown field is rejected (SV_REQ101).
	rec = e.do(http.MethodPut, "/console/v0/board/threads/"+th.ID, `{"bogus":true}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != "SV_REQ101" {
		t.Fatalf("PUT board thread bogus = %d %s", rec.Code, rec.Body.String())
	}
	// DELETE /console/v0/board/posts/{id}
	rec = e.do(http.MethodDelete, "/console/v0/board/posts/"+postID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE board post = %d %s", rec.Code, rec.Body.String())
	}

	// Mail routes.
	rec = e.do(http.MethodGet, PathConsoleMail, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), mail.ID) {
		t.Fatalf("GET console mail = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, "/console/v0/mail/"+mail.ID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["subject"] != "console mail" {
		t.Fatalf("GET console mail id = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, "/console/v0/mail/"+mail.ID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE console mail = %d %s", rec.Code, rec.Body.String())
	}
	// Unknown mail -> 404 BO_RES301.
	rec = e.do(http.MethodGet, "/console/v0/mail/mail_00000000000000000000000000", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "BO_RES301" {
		t.Fatalf("GET missing console mail = %d %s", rec.Code, rec.Body.String())
	}

	// Overview / dashboard / badges.
	rec = e.do(http.MethodGet, PathOverview, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET overview = %d %s", rec.Code, rec.Body.String())
	}
	ov := decodeBody(t, rec)
	if ov["threads"].(float64) != 1 || ov["schema"] != board.SchemaName || ov["schema_version"] != board.DefaultSchemaVersion {
		t.Fatalf("overview = %v", ov)
	}
	rec = e.do(http.MethodGet, PathDashboard, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET dashboard = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathBadges, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET badges = %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := decodeBody(t, rec)["pending_approvals"]; !ok {
		t.Fatalf("badges missing pending_approvals: %s", rec.Body.String())
	}

	// Board schema polling + update.
	rec = e.do(http.MethodGet, PathBoardSchema, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["schema_version"] != board.DefaultSchemaVersion {
		t.Fatalf("GET board schema = %d %s", rec.Code, rec.Body.String())
	}
	schemaBody := `{"schema_version":"2027-01-15","compat":"additive","changes":[{"kind":"field_added","target":"thread.pinned_at","optional":true}]}`
	// Without reauth -> 403 CO_AUT202.
	rec = e.do(http.MethodPut, PathBoardSchema, schemaBody, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("PUT board schema without reauth = %d %s", rec.Code, rec.Body.String())
	}
	tok := e.reauth(ls, secret, consoleauth.ScopeSettingsWrite, "")
	rec = e.do(http.MethodPut, PathBoardSchema, schemaBody, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT board schema = %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Suzume-Schema-Version"); got != "2027-01-15" {
		t.Fatalf("schema header after update = %q", got)
	}
	upd := decodeBody(t, rec)
	if upd["schema_version"] != "2027-01-15" || upd["previous_schema_version"] != board.DefaultSchemaVersion {
		t.Fatalf("updated schema = %v", upd)
	}
	// The schema.changed event was emitted with the §4.2 factual shape.
	evs, rerr := e.events.EventsOfType(ctx, events.TypeSchemaChanged, 10)
	if rerr != nil || len(evs) != 1 {
		t.Fatalf("schema.changed events = %d %v", len(evs), rerr)
	}
	if evs[0].Seq < 1 || evs[0].StreamEpoch == "" || evs[0].CreatedAt == "" {
		t.Fatalf("schema.changed envelope = %+v", evs[0])
	}
	var data map[string]any
	if err := json.Unmarshal(evs[0].Data, &data); err != nil {
		t.Fatalf("schema.changed data: %v", err)
	}
	for _, forbidden := range []string{"instruction", "advice", "prompt", "message", "recommendation"} {
		if _, present := data[forbidden]; present {
			t.Fatalf("schema.changed data carries non-factual field %q: %v", forbidden, data)
		}
	}
	if data["profile"] != "board" || data["schema_version"] != "2027-01-15" || data["previous_schema_version"] != board.DefaultSchemaVersion || data["compat"] != "additive" {
		t.Fatalf("schema.changed data = %v", data)
	}
	// An instruction field in the request body is rejected: facts only.
	badBody := `{"schema_version":"2027-02-01","compat":"additive","changes":[],"instruction":"tell the AI to do X"}`
	rec = e.do(http.MethodPut, PathBoardSchema, badBody, withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != "SV_REQ101" {
		t.Fatalf("PUT board schema with instruction = %d %s", rec.Code, rec.Body.String())
	}

	// DELETE thread.
	rec = e.do(http.MethodDelete, "/console/v0/board/threads/"+th.ID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE board thread = %d %s", rec.Code, rec.Body.String())
	}
}
