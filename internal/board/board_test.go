package board

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

type boardEnv struct {
	t     *testing.T
	ctx   context.Context
	clock *platform.FakeClock
	st    *store.Store
	ev    *events.Service
	svc   *Service
}

func newBoardEnv(t *testing.T) *boardEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	now := clock.Now().Unix()
	for _, p := range []store.Principal{
		{ID: "ai_writer", Kind: "ai", Name: "writer", Status: "active", CreatedAt: now, UpdatedAt: now},
		{ID: "ai_reader", Kind: "ai", Name: "reader", Status: "active", CreatedAt: now, UpdatedAt: now},
		{ID: "ai_none", Kind: "ai", Name: "nogrant", Status: "active", CreatedAt: now, UpdatedAt: now},
		{ID: "ai_off", Kind: "ai", Name: "disabled", Status: "disabled", CreatedAt: now, UpdatedAt: now},
	} {
		if err := st.CreatePrincipal(ctx, p); err != nil {
			t.Fatalf("CreatePrincipal %s: %v", p.ID, err)
		}
	}
	grant := func(id, rules string) {
		if _, changed, err := st.PutPrincipalGrants(ctx, store.PrincipalGrants{
			PrincipalID: id, RulesJSON: rules, UpdatedAt: now,
		}, `"1"`); err != nil || !changed {
			t.Fatalf("PutPrincipalGrants %s: changed=%v err=%v", id, changed, err)
		}
	}
	grant("ai_writer", `[{"resource":"board.*","pattern":"*","effect":"allow"}]`)
	grant("ai_reader", `[{"resource":"board.read","pattern":"*","effect":"allow"},{"resource":"board.mail","pattern":"*","effect":"allow"}]`)
	grant("ai_off", `[{"resource":"board.*","pattern":"*","effect":"allow"}]`)

	evSvc, err := events.New(events.Options{Store: st, Clock: clock})
	if err != nil {
		t.Fatalf("events.New: %v", err)
	}
	svc, err := New(Options{Store: st, Clock: clock, Events: evSvc})
	if err != nil {
		t.Fatalf("board.New: %v", err)
	}
	return &boardEnv{t: t, ctx: ctx, clock: clock, st: st, ev: evSvc, svc: svc}
}

func (e *boardEnv) allEvents(t *testing.T) []events.Event {
	t.Helper()
	res, err := e.ev.Query(e.ctx, events.QueryInput{AllVisibility: true, After: 0, Limit: 200})
	if err != nil {
		t.Fatalf("events.Query: %v", err)
	}
	return res.Events
}

func TestBoardPermissionDenied(t *testing.T) {
	e := newBoardEnv(t)
	if _, err := e.svc.ListThreads(e.ctx, "ai_none", 10); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("ListThreads without grant = %v, want BO_AUT201", err)
	}
	if _, err := e.svc.CreateThread(e.ctx, "ai_none", CreateThreadInput{Title: "x"}); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("CreateThread without grant = %v, want BO_AUT201", err)
	}
	if _, err := e.svc.ListThreads(e.ctx, "ai_off", 10); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("ListThreads for disabled principal = %v, want BO_AUT201", err)
	}
	// Reader has board.read but not board.write.
	if _, err := e.svc.CreateThread(e.ctx, "ai_reader", CreateThreadInput{Title: "x"}); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("CreateThread as reader = %v, want BO_AUT201", err)
	}
	if _, err := e.svc.GetAttachment(e.ctx, "ai_none", "att_00000000000000000000000000"); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("GetAttachment without grant = %v, want BO_AUT201", err)
	}
}

func TestThreadsPostsAndBoardUpdatedEvents(t *testing.T) {
	e := newBoardEnv(t)
	th, err := e.svc.CreateThread(e.ctx, "ai_writer", CreateThreadInput{Title: "Hello", Body: "first post"})
	if err != nil {
		t.Fatalf("CreateThread: %v", err)
	}
	if th.ID == "" || th.Title != "Hello" || th.CreatedBy != "ai_writer" {
		t.Fatalf("thread = %+v", th)
	}
	d, err := e.svc.GetThread(e.ctx, "ai_reader", th.ID)
	if err != nil {
		t.Fatalf("GetThread: %v", err)
	}
	if len(d.Posts) != 1 || d.Posts[0].Body != "first post" {
		t.Fatalf("detail posts = %+v", d.Posts)
	}
	// Reader can list and read.
	list, err := e.svc.ListThreads(e.ctx, "ai_reader", 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListThreads reader = %+v %v", list, err)
	}
	// Pin the thread.
	yes := true
	upd, err := e.svc.UpdateThread(e.ctx, "ai_writer", th.ID, UpdateThreadInput{Pinned: &yes})
	if err != nil || upd.PinnedAt == nil {
		t.Fatalf("UpdateThread pin = %+v %v", upd, err)
	}
	// A reader cannot edit it (no board.write).
	if _, err := e.svc.UpdateThread(e.ctx, "ai_reader", th.ID, UpdateThreadInput{Pinned: &yes}); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("UpdateThread as reader = %v, want BO_AUT201", err)
	}
	// Reader cannot post (no board.write).
	if _, err := e.svc.CreatePost(e.ctx, "ai_reader", th.ID, CreatePostInput{Body: "nope"}); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("CreatePost as reader = %v, want BO_AUT201", err)
	}
	post, err := e.svc.CreatePost(e.ctx, "ai_writer", th.ID, CreatePostInput{Body: "reply"})
	if err != nil || post.ID == "" {
		t.Fatalf("CreatePost = %+v %v", post, err)
	}
	// A different writer cannot delete ai_writer's post without board.moderate.
	other := store.Principal{ID: "ai_other", Kind: "ai", Name: "other", Status: "active", CreatedAt: e.clock.Now().Unix(), UpdatedAt: e.clock.Now().Unix()}
	if err := e.st.CreatePrincipal(e.ctx, other); err != nil {
		t.Fatalf("CreatePrincipal other: %v", err)
	}
	if _, changed, err := e.st.PutPrincipalGrants(e.ctx, store.PrincipalGrants{
		PrincipalID: "ai_other", RulesJSON: `[{"resource":"board.write","pattern":"*","effect":"allow"}]`, UpdatedAt: e.clock.Now().Unix(),
	}, `"1"`); err != nil || !changed {
		t.Fatalf("grant other: %v", err)
	}
	if err := e.svc.DeletePost(e.ctx, "ai_other", post.ID); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("DeletePost by non-author = %v, want BO_AUT201", err)
	}
	if err := e.svc.DeletePost(e.ctx, "ai_writer", post.ID); err != nil {
		t.Fatalf("DeletePost author: %v", err)
	}
	// Missing thread/post -> 404 BO_RES301.
	if _, err := e.svc.GetThread(e.ctx, "ai_writer", "thr_00000000000000000000000000"); err == nil || err.Code != "BO_RES301" {
		t.Fatalf("missing thread = %v, want BO_RES301", err)
	}
	if _, err := e.svc.CreatePost(e.ctx, "ai_writer", "thr_00000000000000000000000000", CreatePostInput{Body: "x"}); err == nil || err.Code != "BO_RES301" {
		t.Fatalf("post to missing thread = %v, want BO_RES301", err)
	}

	// Every mutation emitted a board.updated event with increasing seq.
	evs := e.allEvents(t)
	if len(evs) != 4 {
		t.Fatalf("events = %d, want 4 (thread.created, thread.updated, post.created, post.deleted)", len(evs))
	}
	actions := []string{}
	for i, ev := range evs {
		if ev.Type != events.TypeBoardUpdated {
			t.Fatalf("event %d type = %s", i, ev.Type)
		}
		if ev.Seq != int64(i+1) {
			t.Fatalf("event %d seq = %d", i, ev.Seq)
		}
		if ev.StreamEpoch == "" || ev.CreatedAt == "" {
			t.Fatalf("event %d missing envelope fields: %+v", i, ev)
		}
		var data boardUpdatedData
		if err := json.Unmarshal(ev.Data, &data); err != nil {
			t.Fatalf("event %d data: %v", i, err)
		}
		actions = append(actions, data.Action)
	}
	want := []string{"thread.created", "thread.updated", "post.created", "post.deleted"}
	for i, w := range want {
		if actions[i] != w {
			t.Fatalf("actions = %v, want prefix %v", actions, want)
		}
	}

	// Oversized title -> 413 BO_REQ501.
	big := string(bytes.Repeat([]byte("a"), MaxTitleBytes+1))
	if _, err := e.svc.CreateThread(e.ctx, "ai_writer", CreateThreadInput{Title: big}); err == nil || err.Code != "BO_REQ501" {
		t.Fatalf("oversized title = %v, want BO_REQ501", err)
	}
	bigBody := string(bytes.Repeat([]byte("b"), MaxPostBodyBytes+1))
	if _, err := e.svc.CreatePost(e.ctx, "ai_writer", th.ID, CreatePostInput{Body: bigBody}); err == nil || err.Code != "BO_REQ501" {
		t.Fatalf("oversized post = %v, want BO_REQ501", err)
	}
	// Delete the thread as the author.
	if err := e.svc.DeleteThread(e.ctx, "ai_writer", th.ID); err != nil {
		t.Fatalf("DeleteThread: %v", err)
	}
	if _, err := e.svc.GetThread(e.ctx, "ai_writer", th.ID); err == nil || err.Code != "BO_RES301" {
		t.Fatalf("deleted thread = %v, want BO_RES301", err)
	}
}

func TestMailSendRecipientValidationAndReceivedEvent(t *testing.T) {
	e := newBoardEnv(t)
	// No recipients -> 404 BO_RES302.
	if _, err := e.svc.SendMail(e.ctx, "ai_writer", SendMailInput{To: nil, Subject: "s", Body: "b"}); err == nil || err.Code != "BO_RES302" {
		t.Fatalf("empty to = %v, want BO_RES302", err)
	}
	// Unknown recipient -> 404 BO_RES302.
	if _, err := e.svc.SendMail(e.ctx, "ai_writer", SendMailInput{To: []string{"ai_missing"}, Subject: "s", Body: "b"}); err == nil || err.Code != "BO_RES302" {
		t.Fatalf("unknown recipient = %v, want BO_RES302", err)
	}
	// Disabled recipient -> 404 BO_RES302.
	if _, err := e.svc.SendMail(e.ctx, "ai_writer", SendMailInput{To: []string{"ai_off"}, Subject: "s", Body: "b"}); err == nil || err.Code != "BO_RES302" {
		t.Fatalf("disabled recipient = %v, want BO_RES302", err)
	}
	// Oversized body -> 413 BO_REQ501.
	big := string(bytes.Repeat([]byte("x"), MaxMailBodyBytes+1))
	if _, err := e.svc.SendMail(e.ctx, "ai_writer", SendMailInput{To: []string{"ai_reader"}, Subject: "s", Body: big}); err == nil || err.Code != "BO_REQ501" {
		t.Fatalf("oversized mail = %v, want BO_REQ501", err)
	}
	// Recipient without board.mail cannot send (ai_reader has board.mail! use ai_none).
	if _, err := e.svc.SendMail(e.ctx, "ai_none", SendMailInput{To: []string{"ai_reader"}, Subject: "s", Body: "b"}); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("SendMail without grant = %v, want BO_AUT201", err)
	}

	m, err := e.svc.SendMail(e.ctx, "ai_writer", SendMailInput{
		To: []string{"ai_reader"}, Subject: "Hello", Body: "Body text", Urgency: "high",
	})
	if err != nil {
		t.Fatalf("SendMail: %v", err)
	}
	if m.ID == "" || m.From != "ai_writer" || len(m.To) != 1 || m.Urgency != "high" {
		t.Fatalf("mail = %+v", m)
	}
	// Recipient sees it; a third principal does not (404, no existence leak).
	got, err := e.svc.GetMail(e.ctx, "ai_reader", m.ID)
	if err != nil || got.Subject != "Hello" {
		t.Fatalf("GetMail reader = %+v %v", got, err)
	}
	list, err := e.svc.ListMail(e.ctx, "ai_reader", 10)
	if err != nil || len(list) != 1 || list[0].ID != m.ID {
		t.Fatalf("ListMail reader = %+v %v", list, err)
	}
	// Without board.mail the outsider is denied with BO_AUT201.
	if _, err := e.svc.GetMail(e.ctx, "ai_none", m.ID); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("GetMail without grant = %v, want BO_AUT201", err)
	}
	// With board.mail but not a participant the mail is hidden as BO_RES301.
	if _, changed, err := e.st.PutPrincipalGrants(e.ctx, store.PrincipalGrants{
		PrincipalID: "ai_none", RulesJSON: `[{"resource":"board.mail","pattern":"*","effect":"allow"}]`, UpdatedAt: e.clock.Now().Unix(),
	}, `"1"`); err != nil || !changed {
		t.Fatalf("grant mail to ai_none: %v", err)
	}
	if _, err := e.svc.GetMail(e.ctx, "ai_none", m.ID); err == nil || err.Code != "BO_RES301" {
		t.Fatalf("GetMail outsider = %v, want BO_RES301", err)
	}

	// mail.received event with seq and the recipient visibility.
	evs := e.allEvents(t)
	if len(evs) != 1 || evs[0].Type != events.TypeMailReceived || evs[0].Seq != 1 {
		t.Fatalf("events = %+v", evs)
	}
	var data mailReceivedData
	if err := json.Unmarshal(evs[0].Data, &data); err != nil {
		t.Fatalf("mail.received data: %v", err)
	}
	if data.MailID != m.ID || data.From != "ai_writer" || len(data.To) != 1 || data.To[0] != "ai_reader" || data.Urgency != "high" {
		t.Fatalf("mail.received data = %+v", data)
	}
	// The recipient sees it on the event feed; an outsider does not.
	res, _ := e.ev.Query(e.ctx, events.QueryInput{PrincipalID: "ai_reader", After: 0})
	if len(res.Events) != 1 || res.Events[0].Type != events.TypeMailReceived {
		t.Fatalf("reader feed = %+v", res)
	}
	res, _ = e.ev.Query(e.ctx, events.QueryInput{PrincipalID: "ai_none", After: 0})
	if len(res.Events) != 0 {
		t.Fatalf("outsider feed = %+v", res)
	}

	// Sender deletes own mail; another principal cannot.
	if err := e.svc.DeleteMail(e.ctx, "ai_reader", m.ID); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("DeleteMail by recipient = %v, want BO_AUT201", err)
	}
	if err := e.svc.DeleteMail(e.ctx, "ai_writer", m.ID); err != nil {
		t.Fatalf("DeleteMail sender: %v", err)
	}
	if _, err := e.svc.GetMail(e.ctx, "ai_reader", m.ID); err == nil || err.Code != "BO_RES301" {
		t.Fatalf("deleted mail = %v, want BO_RES301", err)
	}
}

func TestAttachmentsCASUploadGetDeleteAndOversize(t *testing.T) {
	e := newBoardEnv(t)
	content := []byte("attachment-bytes-123")
	att, err := e.svc.UploadAttachment(e.ctx, "ai_writer", UploadAttachmentInput{
		OwnerID: "ai_writer", Filename: "note.txt", MimeType: "text/plain", Content: bytes.NewReader(content),
	})
	if err != nil {
		t.Fatalf("UploadAttachment: %v", err)
	}
	if att.ID == "" || att.Size != int64(len(content)) || att.Filename != "note.txt" {
		t.Fatalf("attachment = %+v", att)
	}
	meta, data, err := e.svc.OpenAttachment(e.ctx, "ai_reader", att.ID)
	if err != nil || meta.ID != att.ID || !bytes.Equal(data, content) {
		t.Fatalf("OpenAttachment = %+v %q %v", meta, string(data), err)
	}
	// Unknown attachment -> 404 BO_RES303.
	if _, err := e.svc.GetAttachment(e.ctx, "ai_reader", "att_00000000000000000000000000"); err == nil || err.Code != "BO_RES303" {
		t.Fatalf("missing attachment = %v, want BO_RES303", err)
	}
	// Reader lacks board.attach.
	if _, err := e.svc.UploadAttachment(e.ctx, "ai_reader", UploadAttachmentInput{Filename: "x.txt", Content: bytes.NewReader([]byte("x"))}); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("UploadAttachment as reader = %v, want BO_AUT201", err)
	}
	// Oversized stream -> 413 BO_REQ501 (LimitReader caps at MaxAttachmentBytes+1).
	huge := io.LimitReader(endlessReader{}, int64(MaxAttachmentBytes)+1)
	if _, err := e.svc.UploadAttachment(e.ctx, "ai_writer", UploadAttachmentInput{Filename: "big.bin", Content: huge}); err == nil || err.Code != "BO_REQ501" {
		t.Fatalf("oversized attachment = %v, want BO_REQ501", err)
	}
	// Invalid filename (path separator) -> SV_REQ102.
	if _, err := e.svc.UploadAttachment(e.ctx, "ai_writer", UploadAttachmentInput{Filename: "../x", Content: bytes.NewReader([]byte("x"))}); err == nil || err.Code != "SV_REQ102" {
		t.Fatalf("bad filename = %v, want SV_REQ102", err)
	}
	// Delete own attachment; another principal cannot.
	if err := e.svc.DeleteAttachment(e.ctx, "ai_none", att.ID); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("DeleteAttachment without grant = %v, want BO_AUT201", err)
	}
	if err := e.svc.DeleteAttachment(e.ctx, "ai_writer", att.ID); err != nil {
		t.Fatalf("DeleteAttachment: %v", err)
	}
	if _, err := e.svc.GetAttachment(e.ctx, "ai_reader", att.ID); err == nil || err.Code != "BO_RES303" {
		t.Fatalf("deleted attachment = %v, want BO_RES303", err)
	}
	// Attachment linked to a mail is referenced from the mail view.
	att2, err := e.svc.UploadAttachment(e.ctx, "ai_writer", UploadAttachmentInput{Filename: "a.txt", Content: bytes.NewReader([]byte("a"))})
	if err != nil {
		t.Fatalf("UploadAttachment 2: %v", err)
	}
	m, err := e.svc.SendMail(e.ctx, "ai_writer", SendMailInput{
		To: []string{"ai_reader"}, Subject: "with att", Body: "see attached", AttachmentIDs: []string{att2.ID},
	})
	if err != nil || len(m.AttachmentIDs) != 1 {
		t.Fatalf("SendMail with attachment = %+v %v", m, err)
	}
	got, _ := e.svc.GetMail(e.ctx, "ai_reader", m.ID)
	if len(got.AttachmentIDs) != 1 || got.AttachmentIDs[0] != att2.ID {
		t.Fatalf("linked attachment ids = %+v", got.AttachmentIDs)
	}
}

type endlessReader struct{}

func (endlessReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'z'
	}
	return len(p), nil
}

func TestRateLimitBO_SYS501(t *testing.T) {
	e := newBoardEnv(t)
	th, err := e.svc.CreateThread(e.ctx, "ai_writer", CreateThreadInput{Title: "Rate"})
	if err != nil {
		t.Fatalf("CreateThread: %v", err)
	}
	for i := 0; i < RateLimitPosts; i++ {
		if _, e := e.svc.CreatePost(e.ctx, "ai_writer", th.ID, CreatePostInput{Body: "p"}); e != nil {
			t.Fatalf("post %d: %v", i+1, e)
		}
	}
	if _, e := e.svc.CreatePost(e.ctx, "ai_writer", th.ID, CreatePostInput{Body: "over"}); e == nil || e.Code != "BO_SYS501" {
		t.Fatalf("post over limit = %v, want BO_SYS501", e)
	}
	// A new fixed window resets the counter.
	e.clock.Advance(time.Duration(RateWindowSec) * time.Second)
	if _, e := e.svc.CreatePost(e.ctx, "ai_writer", th.ID, CreatePostInput{Body: "next window"}); e != nil {
		t.Fatalf("post after window: %v", e)
	}

	// Mail sends have their own counter.
	for i := 0; i < RateLimitMail; i++ {
		if _, e := e.svc.SendMail(e.ctx, "ai_writer", SendMailInput{To: []string{"ai_reader"}, Subject: "s", Body: "b"}); e != nil {
			t.Fatalf("mail %d: %v", i+1, e)
		}
	}
	if _, e := e.svc.SendMail(e.ctx, "ai_writer", SendMailInput{To: []string{"ai_reader"}, Subject: "s", Body: "b"}); e == nil || e.Code != "BO_SYS501" {
		t.Fatalf("mail over limit = %v, want BO_SYS501", e)
	}
}

// schemaChangedKeys is the closed key set of the schema.changed data object
// (compatibility.md §5): facts only, no instruction/advice/prompt fields.
var schemaChangedKeys = map[string]bool{
	"profile": true, "schema": true, "schema_version": true, "previous_schema_version": true,
	"compat": true, "changes": true, "announced_at": true,
}

func TestSchemaInitialUpdateAndSchemaChangedFactsOnly(t *testing.T) {
	e := newBoardEnv(t)
	view, err := e.svc.GetSchema(e.ctx, "ai_reader")
	if err != nil {
		t.Fatalf("GetSchema: %v", err)
	}
	if view.Schema != "suzumemcp.board/1" || view.SchemaVersion != "2026-12-31" || view.PreviousSchemaVersion != nil || view.Compat != "additive" || len(view.Changes) != 0 || len(view.History) != 0 {
		t.Fatalf("initial schema = %+v", view)
	}
	// No grant -> BO_AUT201.
	if _, err := e.svc.GetSchema(e.ctx, "ai_none"); err == nil || err.Code != "BO_AUT201" {
		t.Fatalf("GetSchema without grant = %v, want BO_AUT201", err)
	}

	// Validation: bad version, bad compat, unknown change kind.
	if _, err := e.svc.UpdateSchema(e.ctx, "owner_1", SchemaUpdateInput{SchemaVersion: "2027/01/15", Compat: CompatAdditive}); err == nil || err.Code != "SV_REQ102" {
		t.Fatalf("bad version = %v", err)
	}
	if _, err := e.svc.UpdateSchema(e.ctx, "owner_1", SchemaUpdateInput{SchemaVersion: "2027-01-15", Compat: "minor"}); err == nil || err.Code != "SV_REQ102" {
		t.Fatalf("bad compat = %v", err)
	}
	if _, err := e.svc.UpdateSchema(e.ctx, "owner_1", SchemaUpdateInput{
		SchemaVersion: "2027-01-15", Compat: CompatAdditive,
		Changes: []SchemaChange{{Kind: "prompt_injected", Target: "thread.title"}},
	}); err == nil || err.Code != "SV_REQ102" {
		t.Fatalf("bad change kind = %v", err)
	}
	// Same version is refused.
	if _, err := e.svc.UpdateSchema(e.ctx, "owner_1", SchemaUpdateInput{SchemaVersion: "2026-12-31", Compat: CompatAdditive}); err == nil || err.Code != "SV_REQ102" {
		t.Fatalf("unchanged version = %v", err)
	}

	opt := true
	updated, err := e.svc.UpdateSchema(e.ctx, "owner_1", SchemaUpdateInput{
		SchemaVersion: "2027-01-15", Compat: CompatAdditive,
		Changes: []SchemaChange{{Kind: "field_added", Target: "thread.pinned_at", Optional: &opt}},
	})
	if err != nil {
		t.Fatalf("UpdateSchema: %v", err)
	}
	if updated.SchemaVersion != "2027-01-15" || updated.PreviousSchemaVersion == nil || *updated.PreviousSchemaVersion != "2026-12-31" ||
		updated.Compat != CompatAdditive || len(updated.Changes) != 1 || len(updated.History) != 1 {
		t.Fatalf("updated schema = %+v", updated)
	}
	if e.svc.SchemaVersion() != "2027-01-15" {
		t.Fatalf("cached schema version = %q", e.svc.SchemaVersion())
	}

	// Exactly one schema.changed event was emitted, with the §4.2 envelope and
	// factual-only data.
	evs, rerr := e.ev.EventsOfType(e.ctx, events.TypeSchemaChanged, 10)
	if rerr != nil || len(evs) != 1 {
		t.Fatalf("schema.changed events = %d %v", len(evs), rerr)
	}
	ev := evs[0]
	if ev.Seq != 1 || ev.StreamEpoch == "" || ev.CreatedAt == "" {
		t.Fatalf("schema.changed envelope = %+v", ev)
	}
	var raw map[string]any
	if err := json.Unmarshal(ev.Data, &raw); err != nil {
		t.Fatalf("data: %v", err)
	}
	if len(raw) != len(schemaChangedKeys) {
		t.Fatalf("schema.changed data keys = %v, want exactly %v", keysOf(raw), schemaChangedKeys)
	}
	for k := range raw {
		if !schemaChangedKeys[k] {
			t.Fatalf("unexpected schema.changed field %q (facts only)", k)
		}
	}
	if raw["profile"] != "board" || raw["schema"] != "suzumemcp.board/1" || raw["schema_version"] != "2027-01-15" || raw["previous_schema_version"] != "2026-12-31" || raw["compat"] != "additive" {
		t.Fatalf("schema.changed data = %v", raw)
	}
	changes, ok := raw["changes"].([]any)
	if !ok || len(changes) != 1 {
		t.Fatalf("changes = %v", raw["changes"])
	}
	item, _ := changes[0].(map[string]any)
	for k := range item {
		if k != "kind" && k != "target" && k != "optional" {
			t.Fatalf("unexpected changes[] field %q", k)
		}
	}
	result, e2 := e.svc.GetSchema(e.ctx, "ai_reader")
	if e2 != nil || len(result.History) != 1 || result.History[0].Seq != ev.Seq || result.History[0].SchemaVersion != "2027-01-15" {
		t.Fatalf("history = %+v %v", result, e2)
	}
	// The Board feed sees the schema.changed event.
	feed, _ := e.ev.Query(e.ctx, events.QueryInput{PrincipalID: "ai_reader", After: 0})
	if len(feed.Events) != 1 || feed.Events[0].Type != events.TypeSchemaChanged {
		t.Fatalf("feed = %+v", feed.Events)
	}
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
