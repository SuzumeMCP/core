package core

import (
	"bytes"
	"context"
	stderrors "errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/board"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/guardrails"
	"github.com/SuzumeMCP/server/internal/guides"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
	"github.com/SuzumeMCP/server/internal/store"
)

type sweepEnv struct {
	t      *testing.T
	ctx    context.Context
	clock  *platform.FakeClock
	st     *store.Store
	app    *App
	ev     *events.Service
	files  *files.Service
	jobs   *jobs.Service
	logBuf *bytes.Buffer
	data   string
	uplDir string
}

func newSweepEnv(t *testing.T) *sweepEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1800000000, 0).UTC())
	cfg := config.Default()
	cfg.PublicURL = "https://suzume.example"
	data := t.TempDir()
	st, err := store.Open(data, store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	now := clock.Now().Unix()
	for _, p := range []store.Principal{
		{ID: "ai_core", Kind: "ai", Name: "ai-core", Status: "active", CreatedAt: now, UpdatedAt: now},
		{ID: "owner_core", Kind: "owner", Name: "owner-core", Status: "active", IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now},
	} {
		if err := st.CreatePrincipal(ctx, p); err != nil {
			t.Fatalf("CreatePrincipal(%s): %v", p.ID, err)
		}
	}
	kek, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{
		Path:      filepath.Join(t.TempDir(), "master.key"),
		LookupEnv: func(string) (string, bool) { return "", false },
	})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK: %v", err)
	}
	t.Cleanup(kek.Zero)
	salt := bytes.Repeat([]byte{0x5a}, 32)
	logBuf := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	consoleSvc, err := consoleauth.NewService(consoleauth.Options{
		Store: st, Config: cfg, Clock: clock, KEK: kek, IPHashSalt: salt, Logger: logger,
	})
	if err != nil {
		t.Fatalf("consoleauth.NewService: %v", err)
	}
	oauthSvc, err := oauth.NewService(oauth.Options{
		Store: st, Config: cfg, Clock: clock,
		Secrets: oauth.Secrets{CodeHMAC: bytes.Repeat([]byte{0x33}, 32), DPoPNonceHMAC: bytes.Repeat([]byte{0x44}, 32)},
		Logger:  logger,
	})
	if err != nil {
		t.Fatalf("oauth.NewService: %v", err)
	}
	prSvc := principals.NewService(st, clock)
	eng := authz.New(st, clock)
	guardrailSvc := guardrails.New(st, clock, nil)
	guideSvc := guides.New(st, clock, nil)
	evSvc, err := events.New(events.Options{Store: st, Clock: clock, Logger: logger})
	if err != nil {
		t.Fatalf("events.New: %v", err)
	}
	jobSvc, err := jobs.New(jobs.Options{Store: st, Clock: clock, Authz: eng, Events: evSvc})
	if err != nil {
		t.Fatalf("jobs.New: %v", err)
	}
	uplDir := filepath.Join(t.TempDir(), "uploads")
	filesSvc, err := files.New(files.Options{
		Store: st, Clock: clock, Authz: eng, Config: cfg, IPHashSalt: salt, UploadDir: uplDir,
	})
	if err != nil {
		t.Fatalf("files.New: %v", err)
	}
	boardSvc, err := board.New(board.Options{Store: st, Clock: clock, Events: evSvc, Authz: eng, Logger: logger})
	if err != nil {
		t.Fatalf("board.New: %v", err)
	}
	app, err := New(Options{
		OAuth: oauthSvc, Principals: prSvc, ConsoleAuth: consoleSvc, Auditor: audit.NewRecorder(clock),
		Clock: clock, Logger: logger, Guardrails: guardrailSvc, Guides: guideSvc, Authz: eng,
		Store: st, Jobs: jobSvc, Files: filesSvc, Events: evSvc, Board: boardSvc,
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	return &sweepEnv{t: t, ctx: ctx, clock: clock, st: st, app: app, ev: evSvc, files: filesSvc, jobs: jobSvc, logBuf: logBuf, data: data, uplDir: uplDir}
}

func (e *sweepEnv) putSettings(doc string) {
	e.t.Helper()
	cur, err := e.st.ConfigDocGet(e.ctx, "settings")
	if err != nil {
		e.t.Fatalf("ConfigDocGet: %v", err)
	}
	if _, err := e.st.ConfigDocPut(e.ctx, "settings", doc, cur.ETag, "test", e.clock.Now().Unix()); err != nil {
		e.t.Fatalf("ConfigDocPut settings: %v", err)
	}
}

// TestSweepWithFakeClock is the H-02 table-driven check: one App.Sweep driven
// by a fake clock removes the expired / over-retention rows of every target
// table while keeping the unexpired / in-window rows. Uploads and share hit
// windows run through the files domain, OAuth / console / pairing / lockout
// rows through the store, and the jobs step via jobs.Service (its tables are
// asserted in internal/jobs/sweep_test.go).
func TestSweepWithFakeClock(t *testing.T) {
	e := newSweepEnv(t)
	ctx := e.ctx
	const day int64 = 86400

	// A small quota makes the upload reservation release observable.
	e.putSettings(`{"storage_max_bytes":100}`)

	t0 := e.clock.Now().Unix()
	// Old upload created "now" (T0) with a temporary part on disk; its 24 h
	// TTL expires long before the sweep time.
	upOld, er := e.files.CreateUpload(ctx, files.UploadCreateInput{PrincipalID: "ai_core", DeclaredSize: 40})
	if er != nil {
		t.Fatalf("CreateUpload old: %v", er)
	}
	if _, er := e.files.PutUploadPart(ctx, files.UploadPartInput{
		UploadID: upOld.ID, PartNo: 1, ContentLength: 3, Body: strings.NewReader("abc"),
	}); er != nil {
		t.Fatalf("PutUploadPart old: %v", er)
	}
	oldUploadDir := filepath.Join(e.uplDir, upOld.ID)
	if _, err := os.Stat(oldUploadDir); err != nil {
		t.Fatalf("expected old upload temp dir: %v", err)
	}

	// Move the fake clock 31 days ahead: the T0 upload is expired beyond any
	// retention window.
	e.clock.Advance(31 * 24 * time.Hour)
	now := e.clock.Now().Unix()
	if now <= t0 {
		t.Fatalf("fake clock did not advance")
	}

	// ---- OAuth seeds at `now` ------------------------------------------------
	mkClient := func(c store.OAuthClient) {
		t.Helper()
		c.RedirectURIs = []string{"https://a.example/cb"}
		c.RedirectHosts = []string{"https://a.example"}
		c.GrantTypes = []string{"authorization_code"}
		c.ResponseTypes = []string{"code"}
		c.TokenEndpointAuthMethod = "none"
		if err := e.st.CreateOAuthClient(ctx, c); err != nil {
			t.Fatalf("CreateOAuthClient %s: %v", c.ClientID, err)
		}
	}
	mkClient(store.OAuthClient{ClientID: "cli_core", ClientName: "core", RegistrationMethod: store.OAuthMethodPreRegistered,
		RegistrationStatus: store.OAuthStatusApproved, CreatedAt: now - 100*day, ApprovedAt: now - 100*day})
	mkClient(store.OAuthClient{ClientID: "cli_pending_old", ClientName: "p-old", RegistrationMethod: store.OAuthMethodDCR,
		RegistrationStatus: store.OAuthStatusPendingApproval, CreatedAt: now - 90100, ExpiresAt: now - 1})
	mkClient(store.OAuthClient{ClientID: "cli_pending_fresh", ClientName: "p-fresh", RegistrationMethod: store.OAuthMethodDCR,
		RegistrationStatus: store.OAuthStatusPendingApproval, CreatedAt: now, ExpiresAt: now + 3600})
	// Approved DCR clients for the unused TTL (oauth_dcr_unused_ttl_sec = 30
	// days): never used and past 30 days -> deleted; within 30 days or used by
	// a successful /token (last_used_at set) -> kept; pre-registered and CIMD
	// clients -> never deleted.
	mkClient(store.OAuthClient{ClientID: "cli_dcr_unused_old", ClientName: "dcr-unused-old", RegistrationMethod: store.OAuthMethodDCR,
		RegistrationStatus: store.OAuthStatusApproved, CreatedAt: now - 40*day, ApprovedAt: now - 40*day})
	mkClient(store.OAuthClient{ClientID: "cli_dcr_unused_fresh", ClientName: "dcr-unused-fresh", RegistrationMethod: store.OAuthMethodDCR,
		RegistrationStatus: store.OAuthStatusApproved, CreatedAt: now - 5*day, ApprovedAt: now - 5*day})
	mkClient(store.OAuthClient{ClientID: "cli_dcr_used", ClientName: "dcr-used", RegistrationMethod: store.OAuthMethodDCR,
		RegistrationStatus: store.OAuthStatusApproved, CreatedAt: now - 120*day, ApprovedAt: now - 120*day, LastUsedAt: now - day})
	mkClient(store.OAuthClient{ClientID: "cli_prereg_unused", ClientName: "prereg-unused", RegistrationMethod: store.OAuthMethodPreRegistered,
		RegistrationStatus: store.OAuthStatusApproved, CreatedAt: now - 400*day, ApprovedAt: now - 400*day})
	mkClient(store.OAuthClient{ClientID: "cli_cimd_unused", ClientName: "cimd-unused", RegistrationMethod: store.OAuthMethodCIMD,
		RegistrationStatus: store.OAuthStatusApproved, CreatedAt: now - 400*day, ApprovedAt: now - 400*day})

	mkRequest := func(id, hmac, status string, createdAt, expiresAt int64) {
		t.Helper()
		if err := e.st.CreateAuthorizeRequest(ctx, store.AuthorizeRequest{
			RequestID: id, CodeHMAC: hmac, ClientID: "cli_core", RedirectURI: "https://a.example/cb",
			RedirectHost: "https://a.example", Resource: "mcp", Scope: "", CodeChallenge: "cc",
			CodeChallengeMethod: "S256", Status: status, WaitCookieHash: "wc_" + id,
			CreatedAt: createdAt, ExpiresAt: expiresAt,
		}); err != nil {
			t.Fatalf("CreateAuthorizeRequest %s: %v", id, err)
		}
	}
	mkRequest("oar_old", "hmac_oar_old", "issued", now-90100, now-90000)
	mkRequest("oar_recent", "hmac_oar_recent", "issued", now-1200, now-600)
	mkRequest("oar_fresh", "hmac_oar_fresh", "issued", now, now+600)
	// Auth codes are created through the real approve -> deliver flow.
	mkCode := func(reqID, codeHash string, codeCreated, codeExpires int64) {
		t.Helper()
		mkRequest(reqID, "hmac_"+reqID, "issued", codeCreated, now+300)
		ok, derr := e.st.DecideAuthorizeRequest(ctx, reqID, true, "owner_core", "", now-10)
		if derr != nil || !ok {
			t.Fatalf("DecideAuthorizeRequest %s: ok=%v err=%v", reqID, ok, derr)
		}
		delivered, derr := e.st.DeliverAuthorizedRequest(ctx, reqID, now, store.AuthCode{
			CodeHash: codeHash, RequestID: reqID, ClientID: "cli_core", PrincipalID: "ai_core",
			Resource: "mcp", Scope: "", RedirectURI: "https://a.example/cb", CodeChallenge: "cc",
			CreatedAt: codeCreated, ExpiresAt: codeExpires,
		})
		if derr != nil || !delivered {
			t.Fatalf("DeliverAuthorizedRequest %s: delivered=%v err=%v", reqID, delivered, derr)
		}
	}
	mkCode("oar_code_old", "code_old", now-1200, now-601)
	mkCode("oar_code_fresh", "code_fresh", now-60, now+60)

	if err := e.st.CreateTokenFamilyWithTokens(ctx,
		store.TokenFamily{FamilyID: "tf_old", PrincipalID: "ai_core", ClientID: "cli_core", Audience: "mcp",
			CreatedAt: now - 100*day, AbsoluteExpiresAt: now - 40*day, RevokedAt: now - 31*day, RevokedReason: "test"},
		[]store.Token{{ID: "tok_old", TokenHash: "hash_tok_old", TokenType: store.TokenTypeAccess, FamilyID: "tf_old",
			ClientID: "cli_core", PrincipalID: "ai_core", Audience: "mcp", IssuedAt: now - 100*day,
			ExpiresAt: now - 40*day, RevokedAt: now - 31*day}},
	); err != nil {
		t.Fatalf("CreateTokenFamilyWithTokens old: %v", err)
	}
	if err := e.st.CreateTokenFamilyWithTokens(ctx,
		store.TokenFamily{FamilyID: "tf_fresh", PrincipalID: "ai_core", ClientID: "cli_core", Audience: "mcp",
			CreatedAt: now, AbsoluteExpiresAt: now + 30*day},
		[]store.Token{{ID: "tok_fresh", TokenHash: "hash_tok_fresh", TokenType: store.TokenTypeAccess, FamilyID: "tf_fresh",
			ClientID: "cli_core", PrincipalID: "ai_core", Audience: "mcp", IssuedAt: now, ExpiresAt: now + 3600}},
	); err != nil {
		t.Fatalf("CreateTokenFamilyWithTokens fresh: %v", err)
	}

	// Nonces: insert the fresh one first because UseNonce/InsertDPoPNonce purge
	// rows already expired at their own createdAt argument.
	if err := e.st.InsertDPoPNonce(ctx, "dpop_fresh", now, now+60); err != nil {
		t.Fatalf("InsertDPoPNonce fresh: %v", err)
	}
	if err := e.st.InsertDPoPNonce(ctx, "dpop_old", now-500, now-1); err != nil {
		t.Fatalf("InsertDPoPNonce old: %v", err)
	}
	if _, err := e.st.UseNonce(ctx, "http_sig_nonce", "kid", "sig_fresh", now, now+180); err != nil {
		t.Fatalf("UseNonce fresh: %v", err)
	}
	if _, err := e.st.UseNonce(ctx, "http_sig_nonce", "kid", "sig_old", now-500, now-1); err != nil {
		t.Fatalf("UseNonce old: %v", err)
	}

	// ---- Console auth seeds ---------------------------------------------------
	if err := e.st.CreateConsoleSession(ctx, store.ConsoleSession{
		ID: "cs_old", SessionHash: "sh_old", AdminPrincipalID: "owner_core", AuthMethod: "cookie_totp",
		UAHash: "ua", InitialIPHash: "ip", CreatedAt: now - 9*day, LastSeenAt: now - 9*day,
		IdleExpiresAt: now - 8*day, MaxExpiresAt: now - 8*day,
	}); err != nil {
		t.Fatalf("CreateConsoleSession old: %v", err)
	}
	if err := e.st.CreateConsoleSession(ctx, store.ConsoleSession{
		ID: "cs_fresh", SessionHash: "sh_fresh", AdminPrincipalID: "owner_core", AuthMethod: "cookie_totp",
		UAHash: "ua", InitialIPHash: "ip", CreatedAt: now, LastSeenAt: now,
		IdleExpiresAt: now + 3600, MaxExpiresAt: now + 86000,
	}); err != nil {
		t.Fatalf("CreateConsoleSession fresh: %v", err)
	}
	if err := e.st.CreateReauthToken(ctx, store.ReauthToken{
		ID: "rt_old", TokenHash: "rh_old", AdminPrincipalID: "owner_core", SessionID: "cs_fresh",
		ActionScope: "oauth.decide", Mode: "scope_reusable", CreatedAt: now - 9*day, ExpiresAt: now - 8*day,
	}); err != nil {
		t.Fatalf("CreateReauthToken old: %v", err)
	}
	if err := e.st.CreateReauthToken(ctx, store.ReauthToken{
		ID: "rt_fresh", TokenHash: "rh_fresh", AdminPrincipalID: "owner_core", SessionID: "cs_fresh",
		ActionScope: "oauth.decide", Mode: "scope_reusable", CreatedAt: now, ExpiresAt: now + 300,
	}); err != nil {
		t.Fatalf("CreateReauthToken fresh: %v", err)
	}
	if err := e.st.CreateConsoleChallenge(ctx, store.ConsoleChallenge{
		ID: "chl_old", ChallengeHash: "chh_old", Purpose: "webauthn_login", CreatedAt: now - 9*day, ExpiresAt: now - 8*day,
	}); err != nil {
		t.Fatalf("CreateConsoleChallenge old: %v", err)
	}
	if err := e.st.CreateConsoleChallenge(ctx, store.ConsoleChallenge{
		ID: "chl_fresh", ChallengeHash: "chh_fresh", Purpose: "webauthn_login", CreatedAt: now, ExpiresAt: now + 300,
	}); err != nil {
		t.Fatalf("CreateConsoleChallenge fresh: %v", err)
	}
	authFail := func(bucket string, at int64) {
		t.Helper()
		if _, err := e.st.RecordAuthFailure(ctx, bucket, "console_login", at, func(prev store.AuthFailure, exists bool, ts int64) store.AuthFailure {
			return store.AuthFailure{FailureCount: 1, WindowStartedAt: ts, BackoffStep: 0}
		}); err != nil {
			t.Fatalf("RecordAuthFailure %s: %v", bucket, err)
		}
	}
	authFail("b_old", now-86401)
	authFail("b_fresh", now-1000)
	if _, err := e.st.RateCounterIncrement(ctx, "rc", now-86401); err != nil {
		t.Fatalf("RateCounterIncrement old: %v", err)
	}
	if _, err := e.st.RateCounterIncrement(ctx, "rc", now-60); err != nil {
		t.Fatalf("RateCounterIncrement fresh: %v", err)
	}

	// ---- Node pairings --------------------------------------------------------
	mkPairing := func(id, status string, expires int64) {
		t.Helper()
		if err := e.st.PairingCreate(ctx, store.Pairing{
			PairingID: id, NodeCommit: "commit", NodeNonce: "nn", ServerNonce: "sn", ServerKeyID: "kid",
			Status: status, CreatedAt: now - 100*day, ExpiresAt: expires,
		}); err != nil {
			t.Fatalf("PairingCreate %s: %v", id, err)
		}
	}
	mkPairing("pair_old", store.PairingDenied, now-90000)
	mkPairing("pair_fresh", store.PairingCommitted, now+600)
	mkPairing("pair_due", store.PairingCommitted, now-1)

	// ---- Fresh upload at `now` (must survive) --------------------------------
	upFresh, er := e.files.CreateUpload(ctx, files.UploadCreateInput{PrincipalID: "ai_core", DeclaredSize: 10})
	if er != nil {
		t.Fatalf("CreateUpload fresh: %v", er)
	}

	// ---- Run the single Sweep -------------------------------------------------
	res, sweepErr := e.app.Sweep(ctx)
	if sweepErr != nil {
		t.Fatalf("Sweep returned error: %v", sweepErr)
	}
	if len(e.logBuf.String()) != 0 {
		t.Errorf("Sweep logged warnings on a clean pass: %s", e.logBuf.String())
	}
	// Every sub-sweep runs in one Sweep, in execution order.
	wantSteps := []string{
		"files.uploads", "files.screenshots", "files.share_hit_windows",
		"oauth.authorize_requests", "oauth.auth_codes", "oauth.pending_clients", "oauth.unused_clients", "oauth.tokens", "oauth.nonces",
		"console.sessions", "console.challenges", "console.lockouts", "nodes.pairings", "approvals", "jobs",
	}
	if len(res.Steps) != len(wantSteps) {
		t.Fatalf("Sweep ran %d steps, want %d: %+v", len(res.Steps), len(wantSteps), res.Steps)
	}
	for i, want := range wantSteps {
		got := res.Steps[i]
		if got.Name != want || got.Err != nil {
			t.Errorf("step %d = %q (err %v), want %q with no error", i, got.Name, got.Err, want)
		}
	}
	// oauth.unused_clients reported the single swept DCR client.
	for _, s := range res.Steps {
		if s.Name == "oauth.unused_clients" && s.Rows != 1 {
			t.Errorf("oauth.unused_clients rows = %d, want 1", s.Rows)
		}
	}

	// Table-driven assertions: expired / over-retention rows are gone and the
	// unexpired / in-window rows stay.
	withRead := func(t *testing.T, fn func(rx *store.DomainRead) error) {
		t.Helper()
		if err := e.st.WithDomainRead(ctx, fn); err != nil {
			t.Fatalf("verify query: %v", err)
		}
	}
	cases := []struct {
		name  string
		check func(t *testing.T)
	}{
		{"files.uploads", func(t *testing.T) {
			uv, er := e.files.GetUpload(ctx, upOld.ID)
			if er != nil || uv.Status != "expired" {
				t.Errorf("old upload = %+v (%v), want expired", uv, er)
			}
			uf, er := e.files.GetUpload(ctx, upFresh.ID)
			if er != nil || uf.Status != "open" {
				t.Errorf("fresh upload = %+v (%v), want open", uf, er)
			}
			if _, err := os.Stat(oldUploadDir); !os.IsNotExist(err) {
				t.Errorf("old upload temp dir still exists: %v", err)
			}
			var parts int64
			withRead(t, func(rx *store.DomainRead) error {
				var qerr error
				parts, qerr = rx.UploadPartsCount(ctx, upOld.ID)
				return qerr
			})
			if parts != 0 {
				t.Errorf("old upload_parts rows remain: %d", parts)
			}
			st, er := e.files.Stats(ctx)
			if er != nil {
				t.Fatalf("Stats: %v", er)
			}
			if st.UploadReservedBytes != 10 {
				t.Errorf("UploadReservedBytes = %d, want 10 (only the fresh upload)", st.UploadReservedBytes)
			}
			// Quota recovered: 10 + 80 <= 100 fits again.
			if _, er := e.files.CreateUpload(ctx, files.UploadCreateInput{PrincipalID: "ai_core", DeclaredSize: 80}); er != nil {
				t.Errorf("quota not released: new upload failed: %v", er)
			}
		}},
		{"oauth.pending_clients", func(t *testing.T) {
			var pendingOld, fresh, core bool
			withRead(t, func(rx *store.DomainRead) error {
				var qerr error
				if pendingOld, qerr = rx.OAuthClientExists(ctx, "cli_pending_old"); qerr != nil {
					return qerr
				}
				if fresh, qerr = rx.OAuthClientExists(ctx, "cli_pending_fresh"); qerr != nil {
					return qerr
				}
				core, qerr = rx.OAuthClientExists(ctx, "cli_core")
				return qerr
			})
			if pendingOld {
				t.Errorf("expired pending client remains")
			}
			if !fresh || !core {
				t.Errorf("in-window clients (cli_pending_fresh, cli_core) must stay")
			}
		}},
		{"oauth.unused_clients", func(t *testing.T) {
			ids := []string{"cli_dcr_unused_old", "cli_dcr_unused_fresh", "cli_dcr_used", "cli_prereg_unused", "cli_cimd_unused", "cli_core"}
			present := map[string]bool{}
			withRead(t, func(rx *store.DomainRead) error {
				for _, id := range ids {
					ok, qerr := rx.OAuthClientExists(ctx, id)
					if qerr != nil {
						return qerr
					}
					present[id] = ok
				}
				return nil
			})
			if present["cli_dcr_unused_old"] {
				t.Errorf("unused approved DCR client past 30 days remains")
			}
			kept := 0
			for _, id := range ids[1:] {
				if present[id] {
					kept++
				}
			}
			if kept != 5 {
				t.Errorf("clients that must stay = %d, want 5 (fresh / used DCR, pre-registered, CIMD, console)", kept)
			}
		}},
		{"oauth.authorize_requests", func(t *testing.T) {
			var oldExists, recentExpired, freshIssued bool
			withRead(t, func(rx *store.DomainRead) error {
				var qerr error
				if oldExists, qerr = rx.AuthorizeRequestExists(ctx, "oar_old"); qerr != nil {
					return qerr
				}
				if recentExpired, qerr = rx.AuthorizeRequestStatusIs(ctx, "oar_recent", "expired"); qerr != nil {
					return qerr
				}
				freshIssued, qerr = rx.AuthorizeRequestStatusIs(ctx, "oar_fresh", "issued")
				return qerr
			})
			if oldExists {
				t.Errorf("request expired > 24h remains")
			}
			if !recentExpired {
				t.Errorf("recently expired request not marked expired")
			}
			if !freshIssued {
				t.Errorf("fresh request must stay issued")
			}
		}},
		{"oauth.auth_codes", func(t *testing.T) {
			var oldExists, freshExists bool
			withRead(t, func(rx *store.DomainRead) error {
				var qerr error
				if oldExists, qerr = rx.AuthCodeExists(ctx, "code_old"); qerr != nil {
					return qerr
				}
				freshExists, qerr = rx.AuthCodeExists(ctx, "code_fresh")
				return qerr
			})
			if oldExists {
				t.Errorf("auth code past expires_at+600 remains")
			}
			if !freshExists {
				t.Errorf("fresh auth code was deleted")
			}
		}},
		{"oauth.tokens", func(t *testing.T) {
			var oldTok, oldFam, freshTok, freshFam bool
			withRead(t, func(rx *store.DomainRead) error {
				var qerr error
				if oldTok, qerr = rx.TokenExists(ctx, "tok_old"); qerr != nil {
					return qerr
				}
				if oldFam, qerr = rx.TokenFamilyExists(ctx, "tf_old"); qerr != nil {
					return qerr
				}
				if freshTok, qerr = rx.TokenExists(ctx, "tok_fresh"); qerr != nil {
					return qerr
				}
				freshFam, qerr = rx.TokenFamilyExists(ctx, "tf_fresh")
				return qerr
			})
			if oldTok {
				t.Errorf("token past 30 days remains")
			}
			if oldFam {
				t.Errorf("token family past 30 days remains")
			}
			if !freshTok {
				t.Errorf("fresh token was deleted")
			}
			if !freshFam {
				t.Errorf("fresh token family was deleted")
			}
		}},
		{"oauth.nonces", func(t *testing.T) {
			var sigOld, sigFresh, dpopOld, dpopFresh bool
			withRead(t, func(rx *store.DomainRead) error {
				var qerr error
				if sigOld, qerr = rx.NonceExists(ctx, "sig_old"); qerr != nil {
					return qerr
				}
				if sigFresh, qerr = rx.NonceExists(ctx, "sig_fresh"); qerr != nil {
					return qerr
				}
				if dpopOld, qerr = rx.DPoPNonceExists(ctx, "dpop_old"); qerr != nil {
					return qerr
				}
				dpopFresh, qerr = rx.DPoPNonceExists(ctx, "dpop_fresh")
				return qerr
			})
			if sigOld {
				t.Errorf("expired nonce remains")
			}
			if !sigFresh {
				t.Errorf("fresh nonce was deleted")
			}
			if dpopOld {
				t.Errorf("expired dpop nonce remains")
			}
			if !dpopFresh {
				t.Errorf("fresh dpop nonce was deleted")
			}
		}},
		{"console.sessions", func(t *testing.T) {
			var csOld, rtOld, csFresh, rtFresh bool
			withRead(t, func(rx *store.DomainRead) error {
				var qerr error
				if csOld, qerr = rx.ConsoleSessionExists(ctx, "cs_old"); qerr != nil {
					return qerr
				}
				if rtOld, qerr = rx.ReauthTokenExists(ctx, "rt_old"); qerr != nil {
					return qerr
				}
				if csFresh, qerr = rx.ConsoleSessionExists(ctx, "cs_fresh"); qerr != nil {
					return qerr
				}
				rtFresh, qerr = rx.ReauthTokenExists(ctx, "rt_fresh")
				return qerr
			})
			if csOld {
				t.Errorf("session past 7 days remains")
			}
			if rtOld {
				t.Errorf("reauth token past 7 days remains")
			}
			if !csFresh {
				t.Errorf("fresh session was deleted")
			}
			if !rtFresh {
				t.Errorf("fresh reauth token was deleted")
			}
		}},
		{"console.challenges", func(t *testing.T) {
			var oldExists, freshExists bool
			withRead(t, func(rx *store.DomainRead) error {
				var qerr error
				if oldExists, qerr = rx.ConsoleChallengeExists(ctx, "chl_old"); qerr != nil {
					return qerr
				}
				freshExists, qerr = rx.ConsoleChallengeExists(ctx, "chl_fresh")
				return qerr
			})
			if oldExists {
				t.Errorf("challenge past 7 days remains")
			}
			if !freshExists {
				t.Errorf("fresh challenge was deleted")
			}
		}},
		{"console.lockouts", func(t *testing.T) {
			var oldAF, freshAF, oldRC, freshRC bool
			withRead(t, func(rx *store.DomainRead) error {
				var qerr error
				if oldAF, qerr = rx.AuthFailureExists(ctx, "b_old"); qerr != nil {
					return qerr
				}
				if freshAF, qerr = rx.AuthFailureExists(ctx, "b_fresh"); qerr != nil {
					return qerr
				}
				if oldRC, qerr = rx.RateCounterWindowExists(ctx, now-86401); qerr != nil {
					return qerr
				}
				freshRC, qerr = rx.RateCounterWindowExists(ctx, now-60)
				return qerr
			})
			if oldAF {
				t.Errorf("auth_failures older than 24h remains")
			}
			if !freshAF {
				t.Errorf("fresh auth_failures was deleted")
			}
			if oldRC {
				t.Errorf("rate_counters older than 24h remains")
			}
			if !freshRC {
				t.Errorf("fresh rate_counters was deleted")
			}
		}},
		{"nodes.pairings", func(t *testing.T) {
			var oldExists, freshCommitted, dueExpired bool
			withRead(t, func(rx *store.DomainRead) error {
				var qerr error
				if oldExists, qerr = rx.PairingExists(ctx, "pair_old"); qerr != nil {
					return qerr
				}
				if freshCommitted, qerr = rx.PairingStatusIs(ctx, "pair_fresh", "committed"); qerr != nil {
					return qerr
				}
				dueExpired, qerr = rx.PairingStatusIs(ctx, "pair_due", "expired")
				return qerr
			})
			if oldExists {
				t.Errorf("terminal pairing past 24h remains")
			}
			if !freshCommitted {
				t.Errorf("fresh pairing must stay committed")
			}
			if !dueExpired {
				t.Errorf("due pairing must become expired")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.check(t) })
	}
}

// TestSweepStepFailureDoesNotStopOtherSteps proves the error isolation: a
// failing or panicking sub-sweep is recorded and logged while the remaining
// steps still run, and all errors are joined in the return value.
func TestSweepStepFailureDoesNotStopOtherSteps(t *testing.T) {
	e := newSweepEnv(t)
	var order []string
	steps := []sweepStep{
		{name: "one", run: func(context.Context, int64) (int64, error) {
			order = append(order, "one")
			return 1, nil
		}},
		{name: "two_fails", run: func(context.Context, int64) (int64, error) {
			order = append(order, "two_fails")
			return 0, stderrors.New("boom")
		}},
		{name: "three_panics", run: func(context.Context, int64) (int64, error) {
			order = append(order, "three_panics")
			panic("kaboom")
		}},
		{name: "four", run: func(context.Context, int64) (int64, error) {
			order = append(order, "four")
			return 7, nil
		}},
	}
	res, err := e.app.runSweep(e.ctx, steps)
	if err == nil {
		t.Fatal("runSweep returned nil error, want joined step errors")
	}
	if len(order) != 4 || order[3] != "four" {
		t.Fatalf("steps ran in order %v, want all four steps to run", order)
	}
	if len(res.Steps) != 4 {
		t.Fatalf("report has %d steps, want 4", len(res.Steps))
	}
	if res.Steps[0].Err != nil || res.Steps[0].Rows != 1 || res.Steps[3].Err != nil || res.Steps[3].Rows != 7 {
		t.Errorf("healthy steps were not reported as expected: %+v", res.Steps)
	}
	if res.Steps[1].Err == nil || !strings.Contains(res.Steps[1].Err.Error(), "boom") {
		t.Errorf("failing step error = %v, want boom", res.Steps[1].Err)
	}
	if res.Steps[2].Err == nil || !strings.Contains(res.Steps[2].Err.Error(), "kaboom") {
		t.Errorf("panicking step error = %v, want panic message", res.Steps[2].Err)
	}
	if !strings.Contains(err.Error(), "sweep two_fails") || !strings.Contains(err.Error(), "sweep three_panics") {
		t.Errorf("joined error = %v, want both failed step names", err)
	}
	logged := e.logBuf.String()
	if !strings.Contains(logged, "step=two_fails") || !strings.Contains(logged, "step=three_panics") {
		t.Errorf("failures were not logged via slog: %s", logged)
	}
}

// TestSweepUnwiredServicesAreSkipped checks nil-safety: a partial App (nil
// files / jobs / store / clock) and even a nil *App sweep without panicking.
func TestSweepUnwiredServicesAreSkipped(t *testing.T) {
	res, err := (&App{}).Sweep(context.Background())
	if err != nil {
		t.Fatalf("zero App Sweep returned %v", err)
	}
	if len(res.Steps) == 0 {
		t.Fatalf("zero App Sweep reported no steps")
	}
	for _, st := range res.Steps {
		if st.Err != nil {
			t.Errorf("unwired step %q failed: %v", st.Name, st.Err)
		}
	}
	var nilApp *App
	if _, err := nilApp.Sweep(context.Background()); err != nil {
		t.Fatalf("nil *App Sweep returned %v", err)
	}
	// A nil files/jobs service inside a wired store is skipped as well.
	app := &App{clock: platform.NewFakeClock(time.Unix(1800000000, 0).UTC()), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if _, err := app.Sweep(context.Background()); err != nil {
		t.Fatalf("App without store Sweep returned %v", err)
	}
}
