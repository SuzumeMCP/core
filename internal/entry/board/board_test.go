package boardentry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/board"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
	"github.com/SuzumeMCP/server/internal/store"
)

type boardHTTPEnv struct {
	t      *testing.T
	ctx    context.Context
	clock  *platform.FakeClock
	cfg    *config.Config
	st     *store.Store
	app    *core.App
	tokens map[string]string
}

func newBoardHTTPEnv(t *testing.T) *boardHTTPEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	cfg := config.Default()
	cfg.PublicURL = "https://suzume.example"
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
	} {
		if err := st.CreatePrincipal(ctx, p); err != nil {
			t.Fatalf("CreatePrincipal: %v", err)
		}
	}
	grant := func(id, rules string) {
		if _, changed, err := st.PutPrincipalGrants(ctx, store.PrincipalGrants{
			PrincipalID: id, RulesJSON: rules, UpdatedAt: now,
		}, `"1"`); err != nil || !changed {
			t.Fatalf("PutPrincipalGrants: %v", err)
		}
	}
	grant("ai_writer", `[{"resource":"board.*","pattern":"*","effect":"allow"}]`)
	grant("ai_reader", `[{"resource":"board.read","pattern":"*","effect":"allow"},{"resource":"board.mail","pattern":"*","effect":"allow"}]`)

	kek, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{Path: t.TempDir() + "/master.key", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK: %v", err)
	}
	t.Cleanup(kek.Zero)
	if _, err := st.InitKeysAndSecrets(ctx, kek, clock.Now()); err != nil {
		t.Fatalf("InitKeysAndSecrets: %v", err)
	}
	salt := bytes.Repeat([]byte{0x5a}, 32)
	csvc, err := consoleauth.NewService(consoleauth.Options{
		Store: st, Config: cfg, Clock: clock, KEK: kek, IPHashSalt: salt,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("consoleauth.NewService: %v", err)
	}
	oauthSvc, err := oauth.NewService(oauth.Options{
		Store: st, Config: cfg, Clock: clock,
		Secrets: oauth.Secrets{CodeHMAC: bytes.Repeat([]byte{0x33}, 32)},
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("oauth.NewService: %v", err)
	}
	prSvc := principals.NewService(st, clock)
	eng := authz.New(st, clock)
	evSvc, err := events.New(events.Options{Store: st, Clock: clock})
	if err != nil {
		t.Fatalf("events.New: %v", err)
	}
	boardSvc, err := board.New(board.Options{Store: st, Clock: clock, Events: evSvc, Authz: eng})
	if err != nil {
		t.Fatalf("board.New: %v", err)
	}
	app, err := core.New(core.Options{
		OAuth: oauthSvc, Principals: prSvc, ConsoleAuth: csvc, Auditor: audit.NewRecorder(clock),
		Clock: clock, Authz: eng, Store: st, Events: evSvc, Board: boardSvc,
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	tokens := map[string]string{}
	for _, id := range []string{"ai_writer", "ai_reader", "ai_none"} {
		issued, perr := prSvc.IssueToken(ctx, id, principals.TokenIssueInput{Audience: "board", Scope: "board"})
		if perr != nil {
			t.Fatalf("IssueToken %s: %v", id, perr)
		}
		tokens[id] = issued.Token
	}
	apiTok, perr := prSvc.IssueToken(ctx, "ai_writer", principals.TokenIssueInput{Audience: "api", Scope: "files"})
	if perr != nil {
		t.Fatalf("IssueToken api: %v", perr)
	}
	tokens["api_writer"] = apiTok.Token
	return &boardHTTPEnv{t: t, ctx: ctx, clock: clock, cfg: cfg, st: st, app: app, tokens: tokens}
}

func (e *boardHTTPEnv) do(method, path, token string, body []byte, contentType string, headers map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	router := httpapi.NewRouter(httpapi.Options{
		Config: e.cfg, Clock: e.clock, BoardSchemaVersion: e.app.BoardSchemaVersion,
	})
	if err := Register(router, Options{Config: e.cfg, Clock: e.clock, Core: e.app}); err != nil {
		e.t.Fatalf("Register: %v", err)
	}
	req := httptest.NewRequest(method, "https://suzume.example"+path, bytes.NewReader(body))
	req.Host = "suzume.example"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	router.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("body is not JSON: %s", body)
	}
	return m
}

func errorCode(t *testing.T, body []byte) string {
	t.Helper()
	s, _ := decodeMap(t, body)["code"].(string)
	return s
}

func assertSchemaHeader(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	if got := rec.Header().Get(httpapi.BoardSchemaVersionHeader); got != want {
		t.Fatalf("%s %q, want %q (status %d body %s)", httpapi.BoardSchemaVersionHeader, got, want, rec.Code, rec.Body.String())
	}
}

func TestBoardAuthAndSchemaHeaderOnEveryResponse(t *testing.T) {
	e := newBoardHTTPEnv(t)
	// Missing token -> 401 SV_OAU201 + board WWW-Authenticate + schema header.
	rec := e.do(http.MethodGet, PathThreads, "", nil, "", nil)
	assertSchemaHeader(t, rec, board.DefaultSchemaVersion)
	if rec.Code != http.StatusUnauthorized || errorCode(t, rec.Body.Bytes()) != "SV_OAU201" {
		t.Fatalf("no token = %d %s", rec.Code, rec.Body.String())
	}
	if ch := rec.Header().Get("WWW-Authenticate"); !strings.Contains(ch, `resource_metadata="https://suzume.example/.well-known/oauth-protected-resource/board"`) {
		t.Fatalf("WWW-Authenticate = %q", ch)
	}
	// Wrong audience (aud=api) -> 403 SV_AUT202, header still present.
	rec = e.do(http.MethodGet, PathThreads, e.tokens["api_writer"], nil, "", nil)
	assertSchemaHeader(t, rec, board.DefaultSchemaVersion)
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != "SV_AUT202" {
		t.Fatalf("wrong audience = %d %s", rec.Code, rec.Body.String())
	}
	// No grant -> 403 BO_AUT201.
	rec = e.do(http.MethodGet, PathThreads, e.tokens["ai_none"], nil, "", nil)
	assertSchemaHeader(t, rec, board.DefaultSchemaVersion)
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != "BO_AUT201" {
		t.Fatalf("no grant = %d %s", rec.Code, rec.Body.String())
	}
	// Unknown /board/v0 path -> 404 with the schema header.
	rec = e.do(http.MethodGet, "/board/v0/nope", e.tokens["ai_reader"], nil, "", nil)
	assertSchemaHeader(t, rec, board.DefaultSchemaVersion)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown board path = %d %s", rec.Code, rec.Body.String())
	}
	// Method not allowed on a registered path -> 405 with the schema header.
	rec = e.do(http.MethodPut, PathThreads, e.tokens["ai_reader"], []byte(`{}`), "application/json", nil)
	assertSchemaHeader(t, rec, board.DefaultSchemaVersion)
	if rec.Code != http.StatusMethodNotAllowed || errorCode(t, rec.Body.Bytes()) != "SV_REQ302" {
		t.Fatalf("405 = %d %s", rec.Code, rec.Body.String())
	}
	// GET /board/v0/schema returns the polling document.
	rec = e.do(http.MethodGet, PathSchema, e.tokens["ai_reader"], nil, "", nil)
	assertSchemaHeader(t, rec, board.DefaultSchemaVersion)
	if rec.Code != http.StatusOK {
		t.Fatalf("schema = %d %s", rec.Code, rec.Body.String())
	}
	m := decodeMap(t, rec.Body.Bytes())
	if m["schema"] != "suzumemcp.board/1" || m["schema_version"] != "2026-12-31" || m["compat"] != "additive" {
		t.Fatalf("schema body = %v", m)
	}
}

func TestBoardThreadsPostsMailHTTP(t *testing.T) {
	e := newBoardHTTPEnv(t)
	writer := e.tokens["ai_writer"]
	reader := e.tokens["ai_reader"]

	// Create thread.
	rec := e.do(http.MethodPost, PathThreads, writer, []byte(`{"title":"HTTP thread","body":"opening"}`), "application/json", nil)
	if rec.Code != http.StatusCreated || rec.Header().Get(httpapi.BoardSchemaVersionHeader) != board.DefaultSchemaVersion {
		t.Fatalf("POST threads = %d %s", rec.Code, rec.Body.String())
	}
	th := decodeMap(t, rec.Body.Bytes())
	threadID, _ := th["id"].(string)
	if threadID == "" || th["title"] != "HTTP thread" {
		t.Fatalf("thread = %v", th)
	}
	// List as reader.
	rec = e.do(http.MethodGet, PathThreads+"?limit=10", reader, nil, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET threads = %d %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Threads []map[string]any `json:"threads"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Threads) != 1 {
		t.Fatalf("threads list = %s", rec.Body.String())
	}
	// Thread detail.
	rec = e.do(http.MethodGet, PathThreads+"/"+threadID, reader, nil, "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"opening"`) {
		t.Fatalf("GET thread = %d %s", rec.Code, rec.Body.String())
	}
	// PATCH pin.
	rec = e.do(http.MethodPatch, PathThreads+"/"+threadID, writer, []byte(`{"pinned":true}`), "application/json", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"pinned_at"`) {
		t.Fatalf("PATCH thread = %d %s", rec.Code, rec.Body.String())
	}
	// Reader cannot PATCH -> BO_AUT201.
	rec = e.do(http.MethodPatch, PathThreads+"/"+threadID, reader, []byte(`{"pinned":false}`), "application/json", nil)
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != "BO_AUT201" {
		t.Fatalf("PATCH as reader = %d %s", rec.Code, rec.Body.String())
	}
	// Reply.
	rec = e.do(http.MethodPost, PathThreads+"/"+threadID+"/posts", writer, []byte(`{"body":"a reply"}`), "application/json", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST posts = %d %s", rec.Code, rec.Body.String())
	}
	postID, _ := decodeMap(t, rec.Body.Bytes())["id"].(string)
	if postID == "" {
		t.Fatalf("post id missing: %s", rec.Body.String())
	}
	// Delete post.
	rec = e.do(http.MethodDelete, "/board/v0/posts/"+postID, writer, nil, "", nil)
	if want := "/board/v0/posts/" + postID; rec.Code != http.StatusOK {
		t.Fatalf("DELETE post %s = %d %s", want, rec.Code, rec.Body.String())
	}
	// Missing thread -> 404 BO_RES301.
	rec = e.do(http.MethodGet, PathThreads+"/thr_00000000000000000000000000", writer, nil, "", nil)
	if rec.Code != http.StatusNotFound || errorCode(t, rec.Body.Bytes()) != "BO_RES301" {
		t.Fatalf("missing thread = %d %s", rec.Code, rec.Body.String())
	}

	// Mail: unknown recipient -> 404 BO_RES302.
	rec = e.do(http.MethodPost, PathMail, writer, []byte(`{"to":["ai_missing"],"subject":"s","body":"b"}`), "application/json", nil)
	if rec.Code != http.StatusNotFound || errorCode(t, rec.Body.Bytes()) != "BO_RES302" {
		t.Fatalf("unknown recipient = %d %s", rec.Code, rec.Body.String())
	}
	// Valid mail -> 201.
	rec = e.do(http.MethodPost, PathMail, writer, []byte(`{"to":["ai_reader"],"subject":"hi","body":"hello","urgency":"urgent"}`), "application/json", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST mail = %d %s", rec.Code, rec.Body.String())
	}
	mailID, _ := decodeMap(t, rec.Body.Bytes())["id"].(string)
	if mailID == "" {
		t.Fatalf("mail id missing: %s", rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathMail, reader, nil, "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), mailID) {
		t.Fatalf("GET mail = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathMail+"/"+mailID, reader, nil, "", nil)
	if rec.Code != http.StatusOK || decodeMap(t, rec.Body.Bytes())["subject"] != "hi" {
		t.Fatalf("GET mail/{id} = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, PathMail+"/"+mailID, reader, nil, "", nil)
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != "BO_AUT201" {
		t.Fatalf("DELETE mail as recipient = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, PathMail+"/"+mailID, writer, nil, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE mail = %d %s", rec.Code, rec.Body.String())
	}

	// Oversized thread title -> 413 BO_REQ501.
	bigTitle := strings.Repeat("a", board.MaxTitleBytes+1)
	rec = e.do(http.MethodPost, PathThreads, writer, []byte(`{"title":"`+bigTitle+`"}`), "application/json", nil)
	if rec.Code != http.StatusRequestEntityTooLarge || errorCode(t, rec.Body.Bytes()) != "BO_REQ501" {
		t.Fatalf("oversized title = %d %s", rec.Code, rec.Body.String())
	}
	// Oversized JSON body (> maxBoardJSONBodyBytes) -> 413 BO_REQ501.
	hugeBody := `{"title":"t","body":"` + strings.Repeat("b", maxBoardJSONBodyBytes+100) + `"}`
	rec = e.do(http.MethodPost, PathThreads, writer, []byte(hugeBody), "application/json", nil)
	if rec.Code != http.StatusRequestEntityTooLarge || errorCode(t, rec.Body.Bytes()) != "BO_REQ501" {
		t.Fatalf("oversized JSON = %d %s", rec.Code, rec.Body.String())
	}

	// Delete thread.
	rec = e.do(http.MethodDelete, PathThreads+"/"+threadID, writer, nil, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE thread = %d %s", rec.Code, rec.Body.String())
	}
}

func multipartBody(t *testing.T, filename, contentType string, data []byte, fields map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("WriteField: %v", err)
		}
	}
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	return buf.Bytes(), mw.FormDataContentType()
}

func TestBoardAttachmentHTTPMultipartFlowAndOversize(t *testing.T) {
	e := newBoardHTTPEnv(t)
	writer := e.tokens["ai_writer"]
	reader := e.tokens["ai_reader"]

	payload := []byte("hello attachment bytes")
	body, ct := multipartBody(t, "report.txt", "text/plain", payload, map[string]string{"title": "ignored"})
	rec := e.do(http.MethodPost, PathAttachments, writer, body, ct, nil)
	if rec.Code != http.StatusCreated || rec.Header().Get(httpapi.BoardSchemaVersionHeader) != board.DefaultSchemaVersion {
		t.Fatalf("POST attachments = %d %s", rec.Code, rec.Body.String())
	}
	att := decodeMap(t, rec.Body.Bytes())
	id, _ := att["id"].(string)
	if id == "" || att["filename"] != "report.txt" || att["size"].(float64) != float64(len(payload)) {
		t.Fatalf("attachment = %v", att)
	}
	// Metadata as reader.
	rec = e.do(http.MethodGet, "/board/v0/attachments/"+id, reader, nil, "", nil)
	if rec.Code != http.StatusOK || decodeMap(t, rec.Body.Bytes())["id"] != id {
		t.Fatalf("GET attachment = %d %s", rec.Code, rec.Body.String())
	}
	// Raw download.
	rec = e.do(http.MethodGet, "/board/v0/attachments/"+id+"?download=1", reader, nil, "", nil)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), payload) {
		t.Fatalf("download = %d %q", rec.Code, rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, `attachment; filename="report.txt"`) {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("nosniff missing on download")
	}
	// Reader cannot upload (no board.attach).
	body, ct = multipartBody(t, "x.txt", "text/plain", []byte("x"), nil)
	rec = e.do(http.MethodPost, PathAttachments, reader, body, ct, nil)
	if rec.Code != http.StatusForbidden || errorCode(t, rec.Body.Bytes()) != "BO_AUT201" {
		t.Fatalf("upload as reader = %d %s", rec.Code, rec.Body.String())
	}
	// Oversized attachment (MaxAttachmentBytes+1) -> 413 BO_REQ501.
	big := bytes.Repeat([]byte("z"), board.MaxAttachmentBytes+1)
	body, ct = multipartBody(t, "big.bin", "application/octet-stream", big, nil)
	rec = e.do(http.MethodPost, PathAttachments, writer, body, ct, nil)
	if rec.Code != http.StatusRequestEntityTooLarge || errorCode(t, rec.Body.Bytes()) != "BO_REQ501" {
		t.Fatalf("oversized attachment = %d %s", rec.Code, rec.Body.String())
	}
	// Wrong content type -> 415 SV_REQ103.
	rec = e.do(http.MethodPost, PathAttachments, writer, []byte("{}"), "application/json", nil)
	if rec.Code != http.StatusUnsupportedMediaType || errorCode(t, rec.Body.Bytes()) != "SV_REQ103" {
		t.Fatalf("wrong content type = %d %s", rec.Code, rec.Body.String())
	}
	// Delete.
	rec = e.do(http.MethodDelete, "/board/v0/attachments/"+id, writer, nil, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE attachment = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, "/board/v0/attachments/"+id, reader, nil, "", nil)
	if rec.Code != http.StatusNotFound || errorCode(t, rec.Body.Bytes()) != "BO_RES303" {
		t.Fatalf("deleted attachment = %d %s", rec.Code, rec.Body.String())
	}
}

func TestBoardRateLimitHTTP429(t *testing.T) {
	e := newBoardHTTPEnv(t)
	writer := e.tokens["ai_writer"]
	rec := e.do(http.MethodPost, PathThreads, writer, []byte(`{"title":"rate"}`), "application/json", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create thread = %d %s", rec.Code, rec.Body.String())
	}
	threadID, _ := decodeMap(t, rec.Body.Bytes())["id"].(string)
	for i := 0; i < board.RateLimitPosts; i++ {
		rec = e.do(http.MethodPost, PathThreads+"/"+threadID+"/posts", writer, []byte(`{"body":"p"}`), "application/json", nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("post %d = %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec = e.do(http.MethodPost, PathThreads+"/"+threadID+"/posts", writer, []byte(`{"body":"over"}`), "application/json", nil)
	assertSchemaHeader(t, rec, board.DefaultSchemaVersion)
	if rec.Code != http.StatusTooManyRequests || errorCode(t, rec.Body.Bytes()) != "BO_SYS501" {
		t.Fatalf("rate limited = %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatalf("Retry-After missing on 429")
	}
}
