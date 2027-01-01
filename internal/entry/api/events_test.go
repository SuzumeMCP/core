package apientry

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

type eventsPage struct {
	Events         []events.Event `json:"events"`
	HasMore        bool           `json:"has_more"`
	NextSeq        int64          `json:"next_seq"`
	ResyncRequired bool           `json:"resync_required"`
	StreamEpoch    string         `json:"stream_epoch"`
}

func TestAPIEventsAuthAndPagination(t *testing.T) {
	e := newAPIEnv(t)
	ctx := e.ctx

	// Missing token -> 401 SV_OAU201 with the API resource metadata challenge.
	rec := e.do(nil, http.MethodGet, PathEvents, "", nil, nil)
	if rec.Code != http.StatusUnauthorized || apiErrorCode(t, rec.Body.Bytes()) != "SV_OAU201" {
		t.Fatalf("no token = %d %s", rec.Code, rec.Body.String())
	}
	if ch := rec.Header().Get("WWW-Authenticate"); !strings.Contains(ch, `resource_metadata="https://suzume.example/.well-known/oauth-protected-resource/api"`) {
		t.Fatalf("WWW-Authenticate = %q", ch)
	}
	// Wrong audience (aud=mcp) -> 403 SV_AUT202.
	mcpTok := e.issueToken("ai_api", "mcp")
	rec = e.do(nil, http.MethodGet, PathEvents, mcpTok, nil, nil)
	if rec.Code != http.StatusForbidden || apiErrorCode(t, rec.Body.Bytes()) != "SV_AUT202" {
		t.Fatalf("wrong audience = %d %s", rec.Code, rec.Body.String())
	}

	// Publish five board.updated events (visible to all) plus one mail event
	// visible only to ai_other.
	for i := 0; i < 5; i++ {
		if _, err := e.ev.Publish(ctx, events.PublishInput{
			Type: events.TypeBoardUpdated, Visibility: events.Visibility{Board: true}, Data: map[string]any{"i": i},
		}); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}
	if _, err := e.ev.Publish(ctx, events.PublishInput{
		Type: events.TypeMailReceived, Visibility: events.Visibility{Principals: []string{"ai_other"}}, Data: map[string]any{"mail_id": "mail_x"},
	}); err != nil {
		t.Fatalf("Publish mail: %v", err)
	}

	// after=0&limit=2 returns a page with has_more and next_seq.
	rec = e.do(nil, http.MethodGet, PathEvents+"?after=0&limit=2&wait=0", e.tok, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET events = %d %s", rec.Code, rec.Body.String())
	}
	var page eventsPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("events body: %v (%s)", err, rec.Body.String())
	}
	if len(page.Events) != 2 || page.Events[0].Seq != 1 || page.Events[1].Seq != 2 || !page.HasMore || page.NextSeq != 2 || page.ResyncRequired {
		t.Fatalf("page 1 = %+v", page)
	}
	if page.Events[0].StreamEpoch == "" || page.Events[0].CreatedAt == "" || page.Events[0].Type != events.TypeBoardUpdated {
		t.Fatalf("envelope = %+v", page.Events[0])
	}
	// Envelope JSON keys are exactly {seq, stream_epoch, type, created_at, data}.
	var rawDoc struct {
		Events []map[string]any `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rawDoc); err != nil || len(rawDoc.Events) != 2 {
		t.Fatalf("raw events doc: %v", err)
	}
	for k := range rawDoc.Events[0] {
		switch k {
		case "seq", "stream_epoch", "type", "created_at", "data":
		default:
			t.Fatalf("unexpected envelope field %q", k)
		}
	}
	// Next page from next_seq.
	rec = e.do(nil, http.MethodGet, PathEvents+"?after=2&limit=2&wait=0", e.tok, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET events page 2 = %d %s", rec.Code, rec.Body.String())
	}
	page = eventsPage{}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || len(page.Events) != 2 || page.Events[0].Seq != 3 || page.NextSeq != 4 || !page.HasMore {
		t.Fatalf("page 2 = %+v (%s)", page, rec.Body.String())
	}
	// Page 3: seq 5 visible, seq 6 is ai_other-only so hidden.
	rec = e.do(nil, http.MethodGet, PathEvents+"?after=4&limit=2&wait=0", e.tok, nil, nil)
	page = eventsPage{}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || len(page.Events) != 1 || page.Events[0].Seq != 5 || page.HasMore {
		t.Fatalf("page 3 = %+v (%s)", page, rec.Body.String())
	}

	// Invalid pagination -> 400 AP_REQ101.
	for _, q := range []string{"?limit=999", "?limit=0", "?after=-1", "?after=abc"} {
		rec = e.do(nil, http.MethodGet, PathEvents+q, e.tok, nil, nil)
		if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec.Body.Bytes()) != "AP_REQ101" {
			t.Fatalf("GET events%s = %d %s, want 400 AP_REQ101", q, rec.Code, rec.Body.String())
		}
	}
	// Invalid wait -> 400 SV_REQ102.
	rec = e.do(nil, http.MethodGet, PathEvents+"?after=5&wait=999", e.tok, nil, nil)
	if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec.Body.Bytes()) != "SV_REQ102" {
		t.Fatalf("wait too large = %d %s", rec.Code, rec.Body.String())
	}

	// Retention: keep only the newest 2 → an older cursor needs a resync.
	if _, e := e.ev.Prune(ctx); e != nil {
		t.Fatalf("Prune: %v", e)
	}
	rec = e.do(nil, http.MethodGet, PathEvents+"?after=1&wait=0", e.tok, nil, nil)
	page = eventsPage{}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || !page.ResyncRequired || len(page.Events) != 0 {
		t.Fatalf("resync page = %+v (%s)", page, rec.Body.String())
	}
	// Epoch mismatch also resyncs.
	rec = e.do(nil, http.MethodGet, PathEvents+"?after=6&stream_epoch=ep_STALE&wait=0", e.tok, nil, nil)
	page = eventsPage{}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || !page.ResyncRequired {
		t.Fatalf("epoch mismatch = %+v (%s)", page, rec.Body.String())
	}
	// The current epoch with after=last_seq is an empty non-resync page.
	rec = e.do(nil, http.MethodGet, PathEvents+"?after=6&wait=0", e.tok, nil, nil)
	page = eventsPage{}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || page.ResyncRequired || len(page.Events) != 0 || page.NextSeq != 6 {
		t.Fatalf("empty page = %+v (%s)", page, rec.Body.String())
	}
}

func TestAPIEventsLongPollWakesOnNewEvent(t *testing.T) {
	e := newAPIEnv(t)
	if _, err := e.ev.Publish(e.ctx, events.PublishInput{
		Type: events.TypeBoardUpdated, Visibility: events.Visibility{Board: true}, Data: map[string]any{"n": 0},
	}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	router := httpapi.NewRouter(httpapi.Options{Config: e.cfg, Clock: e.clock})
	if err := Register(router, Options{Config: e.cfg, Clock: e.clock, Core: e.app}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://suzume.example/api/v0/events?after=1&wait=5", nil)
	req.Host = "suzume.example"
	req.Header.Set("Authorization", "Bearer "+e.tok)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		router.Handler().ServeHTTP(rec, req)
		close(done)
	}()
	time.Sleep(80 * time.Millisecond)
	pubAt := time.Now()
	if _, err := e.ev.Publish(e.ctx, events.PublishInput{
		Type: events.TypeMailReceived, Visibility: events.Visibility{Principals: []string{"ai_api"}}, Data: map[string]any{"mail_id": "mail_live"},
	}); err != nil {
		t.Fatalf("Publish during wait: %v", err)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("long-poll did not return after the new event")
	}
	if waited := time.Since(pubAt); waited > time.Second {
		t.Fatalf("long-poll wake latency = %v, want immediate", waited)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("long-poll status = %d %s", rec.Code, rec.Body.String())
	}
	var page eventsPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("long-poll body: %v", err)
	}
	if len(page.Events) != 1 || page.Events[0].Seq != 2 || page.Events[0].Type != events.TypeMailReceived || page.NextSeq != 2 {
		t.Fatalf("long-poll page = %+v", page)
	}
}

// TestAPIEventsLongPollEmpty200 proves the maximum-wait case returns 200 with
// an empty page (not an error), well below the 100 s Cloudflare Tunnel limit.
func TestAPIEventsLongPollEmpty200(t *testing.T) {
	e := newAPIEnv(t)
	if _, err := e.ev.Publish(e.ctx, events.PublishInput{
		Type: events.TypeBoardUpdated, Visibility: events.Visibility{Board: true}, Data: map[string]any{"n": 0},
	}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	start := time.Now()
	rec := e.do(nil, http.MethodGet, PathEvents+"?after=1&wait=1", e.tok, nil, nil)
	elapsed := time.Since(start)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty long-poll = %d %s", rec.Code, rec.Body.String())
	}
	var page eventsPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("body: %v", err)
	}
	if len(page.Events) != 0 || page.HasMore || page.ResyncRequired || page.NextSeq != 1 || page.StreamEpoch == "" {
		t.Fatalf("empty long-poll page = %+v", page)
	}
	if elapsed < 900*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("empty long-poll elapsed = %v, want ~1s", elapsed)
	}
	// The configured maximum is below the 100 s Cloudflare Tunnel timeout.
	if e.cfg.API.EventsLongPollSec <= 0 || e.cfg.API.EventsLongPollSec > 60 || events.MaxWaitSec >= 100 {
		t.Fatalf("events_long_poll_sec = %d, MaxWaitSec = %d", e.cfg.API.EventsLongPollSec, events.MaxWaitSec)
	}
}
