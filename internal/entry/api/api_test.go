package apientry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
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
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/guardrails"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
	"github.com/SuzumeMCP/server/internal/store"
)

type apiEnv struct {
	t     *testing.T
	ctx   context.Context
	clock *platform.FakeClock
	cfg   *config.Config
	st    *store.Store
	app   *core.App
	ev    *events.Service
	jobs  *jobs.Service
	board *board.Service
	tok   string
}

func newAPIEnv(t *testing.T) *apiEnv {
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
	if err := st.CreatePrincipal(ctx, store.Principal{
		ID: "ai_api", Kind: "ai", Name: "api-ai", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal: %v", err)
	}
	if err := st.CreatePrincipal(ctx, store.Principal{
		ID: "ai_other", Kind: "ai", Name: "other-ai", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal other: %v", err)
	}
	kek, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{Path: t.TempDir() + "/master.key", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK: %v", err)
	}
	t.Cleanup(kek.Zero)
	if _, err := st.InitKeysAndSecrets(ctx, kek, clock.Now()); err != nil {
		t.Fatalf("InitKeysAndSecrets: %v", err)
	}
	keys, err := st.LoadAndVerifyKeys(ctx, kek)
	if err != nil {
		t.Fatalf("LoadAndVerifyKeys: %v", err)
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
	_ = keys
	prSvc := principals.NewService(st, clock)
	eng := authz.New(st, clock)
	filesSvc, err := files.New(files.Options{Store: st, Clock: clock, Authz: eng, Config: cfg, IPHashSalt: salt})
	if err != nil {
		t.Fatalf("files.New: %v", err)
	}
	evSvc, err := events.New(events.Options{
		Store: st, Clock: clock,
		Retention: func(context.Context) (int, int64) { return 2, 0 },
	})
	if err != nil {
		t.Fatalf("events.New: %v", err)
	}
	boardSvc, err := board.New(board.Options{Store: st, Clock: clock, Events: evSvc, Authz: eng})
	if err != nil {
		t.Fatalf("board.New: %v", err)
	}
	// PR-E3: the job queue shares the event registry so terminal job
	// transitions publish job.finished inside the same transaction.
	grSvc := guardrails.New(st, clock, nil)
	jobSvc, err := jobs.New(jobs.Options{Store: st, Clock: clock, Authz: eng, Events: evSvc})
	if err != nil {
		t.Fatalf("jobs.New: %v", err)
	}
	app, err := core.New(core.Options{
		OAuth: oauthSvc, Principals: prSvc, ConsoleAuth: csvc, Auditor: audit.NewRecorder(clock),
		Clock: clock, Guardrails: grSvc, Authz: eng, Store: st, Jobs: jobSvc, Files: filesSvc, Events: evSvc, Board: boardSvc,
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	issued, perr := prSvc.IssueToken(ctx, "ai_api", principals.TokenIssueInput{Audience: "api", Scope: "files"})
	if perr != nil {
		t.Fatalf("IssueToken: %v", perr)
	}
	return &apiEnv{t: t, ctx: ctx, clock: clock, cfg: cfg, st: st, app: app, ev: evSvc, jobs: jobSvc, board: boardSvc, tok: issued.Token}
}

func (e *apiEnv) issueToken(principalID, audience string) string {
	e.t.Helper()
	prSvc := principals.NewService(e.st, e.clock)
	issued, er := prSvc.IssueToken(e.ctx, principalID, principals.TokenIssueInput{Audience: audience, Scope: "files"})
	if er != nil {
		e.t.Fatalf("IssueToken(%s,%s): %v", principalID, audience, er)
	}
	return issued.Token
}

func (e *apiEnv) do(cfg *config.Config, method, path, token string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	if cfg == nil {
		cfg = e.cfg
	}
	router := httpapi.NewRouter(httpapi.Options{Config: cfg, Clock: e.clock})
	if err := Register(router, Options{Config: cfg, Clock: e.clock, Core: e.app}); err != nil {
		e.t.Fatalf("Register: %v", err)
	}
	req := httptest.NewRequest(method, "https://suzume.example"+path, bytes.NewReader(body))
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

func apiErrorCode(t *testing.T, body []byte) string {
	t.Helper()
	var m struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("error body is not JSON: %s", body)
	}
	return m.Code
}

func shaHexStr(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestAPIUploadsAuthAndFeatureFlag(t *testing.T) {
	e := newAPIEnv(t)

	// Missing token -> 401 SV_OAU201 with the API WWW-Authenticate challenge.
	rec := e.do(nil, http.MethodPost, PathUploads, "", []byte(`{"declared_size":5}`), map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusUnauthorized || apiErrorCode(t, rec.Body.Bytes()) != "SV_OAU201" {
		t.Fatalf("no token = %d %s", rec.Code, rec.Body.String())
	}
	if ch := rec.Header().Get("WWW-Authenticate"); !strings.Contains(ch, `resource_metadata="https://suzume.example/.well-known/oauth-protected-resource/api"`) {
		t.Fatalf("WWW-Authenticate = %q", ch)
	}
	// Invalid token -> 401 SV_OAU202.
	rec = e.do(nil, http.MethodPost, PathUploads, "bogus-token", []byte(`{"declared_size":5}`), map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusUnauthorized || apiErrorCode(t, rec.Body.Bytes()) != "SV_OAU202" {
		t.Fatalf("bad token = %d %s", rec.Code, rec.Body.String())
	}
	// Wrong audience (aud=mcp) -> 403 SV_AUT202.
	mcpTok := e.issueToken("ai_api", "mcp")
	rec = e.do(nil, http.MethodPost, PathUploads, mcpTok, []byte(`{"declared_size":5}`), map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusForbidden || apiErrorCode(t, rec.Body.Bytes()) != "SV_AUT202" {
		t.Fatalf("mcp audience token = %d %s", rec.Code, rec.Body.String())
	}
	// api.uploads_enabled=false -> 403 SV_AUT204 even with a valid token.
	offCfg := config.Default()
	offCfg.API.UploadsEnabled = false
	rec = e.do(offCfg, http.MethodPost, PathUploads, e.tok, []byte(`{"declared_size":5}`), map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusForbidden || apiErrorCode(t, rec.Body.Bytes()) != "SV_AUT204" {
		t.Fatalf("uploads disabled = %d %s", rec.Code, rec.Body.String())
	}
}

func TestAPIUploadsMultipartFlow(t *testing.T) {
	e := newAPIEnv(t)
	content := "hello"
	rec := e.do(nil, http.MethodPost, PathUploads, e.tok,
		[]byte(`{"declared_size":5,"sha256":"`+shaHexStr(content)+`"}`),
		map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create upload = %d %s", rec.Code, rec.Body.String())
	}
	var up struct {
		ID           string `json:"id"`
		Status       string `json:"status"`
		NextPart     int    `json:"next_part"`
		ReservedSize int64  `json:"reserved_bytes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &up); err != nil || up.ID == "" || up.Status != "open" || up.ReservedSize != 5 {
		t.Fatalf("create body = %s", rec.Body.String())
	}
	// Part 2 before part 1 -> 400 AP_UPL101.
	rec = e.do(nil, http.MethodPut, "/api/v0/uploads/"+up.ID+"/parts/2", e.tok, []byte("lo"), nil)
	if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec.Body.Bytes()) != "AP_UPL101" {
		t.Fatalf("out of order = %d %s", rec.Code, rec.Body.String())
	}
	// Part 1 with a mismatching Upload-Offset -> 400 AP_UPL101.
	rec = e.do(nil, http.MethodPut, "/api/v0/uploads/"+up.ID+"/parts/1", e.tok, []byte("he"), map[string]string{"Upload-Offset": "3"})
	if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec.Body.Bytes()) != "AP_UPL101" {
		t.Fatalf("bad offset = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(nil, http.MethodPut, "/api/v0/uploads/"+up.ID+"/parts/1", e.tok, []byte("he"), map[string]string{"Upload-Offset": "0"})
	if rec.Code != http.StatusOK {
		t.Fatalf("part 1 = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(nil, http.MethodPut, "/api/v0/uploads/"+up.ID+"/parts/2", e.tok, []byte("llo"), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("part 2 = %d %s", rec.Code, rec.Body.String())
	}
	// Another principal cannot touch this upload -> 404 AP_UPL301.
	otherTok := e.issueToken("ai_other", "api")
	rec = e.do(nil, http.MethodPost, "/api/v0/uploads/"+up.ID+"/complete", otherTok, nil, nil)
	if rec.Code != http.StatusNotFound || apiErrorCode(t, rec.Body.Bytes()) != "AP_UPL301" {
		t.Fatalf("other principal complete = %d %s", rec.Code, rec.Body.String())
	}
	// Complete -> CAS stores the blob.
	rec = e.do(nil, http.MethodPost, "/api/v0/uploads/"+up.ID+"/complete", e.tok, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("complete = %d %s", rec.Code, rec.Body.String())
	}
	var done struct {
		Status string `json:"status"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &done); err != nil || done.Status != "completed" || done.SHA256 != shaHexStr(content) || done.Size != 5 {
		t.Fatalf("complete body = %s", rec.Body.String())
	}
	st, er := e.app.FileStats(e.ctx)
	if er != nil || st.BlobCount != 1 || st.BlobBytes != 5 || st.UploadReservedBytes != 0 {
		t.Fatalf("stats after complete = %+v (%v)", st, er)
	}

	// Abort flow through DELETE.
	rec = e.do(nil, http.MethodPost, PathUploads, e.tok, []byte(`{"declared_size":4}`), map[string]string{"Content-Type": "application/json"})
	var up2 struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &up2)
	rec = e.do(nil, http.MethodDelete, "/api/v0/uploads/"+up2.ID, e.tok, nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"aborted"`) {
		t.Fatalf("abort = %d %s", rec.Code, rec.Body.String())
	}

	// Checksum mismatch -> 409 AP_UPL401.
	rec = e.do(nil, http.MethodPost, PathUploads, e.tok, []byte(`{"declared_size":3,"sha256":"`+shaHexStr("abc")+`"}`), map[string]string{"Content-Type": "application/json"})
	var up3 struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &up3)
	if rec = e.do(nil, http.MethodPut, "/api/v0/uploads/"+up3.ID+"/parts/1", e.tok, []byte("xyz"), nil); rec.Code != http.StatusOK {
		t.Fatalf("mismatch part = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(nil, http.MethodPost, "/api/v0/uploads/"+up3.ID+"/complete", e.tok, nil, nil)
	if rec.Code != http.StatusConflict || apiErrorCode(t, rec.Body.Bytes()) != "AP_UPL401" {
		t.Fatalf("checksum mismatch = %d %s", rec.Code, rec.Body.String())
	}
}
