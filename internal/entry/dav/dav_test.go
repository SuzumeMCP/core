package dav

import (
	"bytes"
	"context"
	"encoding/base64"
	stderrors "errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
	"github.com/SuzumeMCP/server/internal/store"
)

type fakeNodeFS struct {
	mu        sync.Mutex
	entries   map[string][]files.NodeEntry
	content   map[string]string
	delay     time.Duration
	listErr   error
	listCalls int
}

func (f *fakeNodeFS) key(nodeID, vpath string) string { return nodeID + "|" + vpath }

func (f *fakeNodeFS) List(ctx context.Context, nodeID, vpath string) ([]files.NodeEntry, error) {
	f.mu.Lock()
	f.listCalls++
	delay, lerr := f.delay, f.listErr
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
	if lerr != nil {
		return nil, lerr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]files.NodeEntry(nil), f.entries[f.key(nodeID, vpath)]...), nil
}

func (f *fakeNodeFS) Stat(ctx context.Context, nodeID, vpath string) (files.NodeEntry, bool, error) {
	f.mu.Lock()
	delay := f.delay
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-ctx.Done():
			return files.NodeEntry{}, false, ctx.Err()
		case <-time.After(delay):
		}
	}
	parent, name := splitParent(vpath)
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.entries[f.key(nodeID, parent)] {
		if e.Name == name {
			return e, true, nil
		}
	}
	return files.NodeEntry{}, false, nil
}

func (f *fakeNodeFS) Open(ctx context.Context, nodeID, vpath string) (io.ReadCloser, files.NodeEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ne, ok, err := func() (files.NodeEntry, bool, error) {
		parent, name := splitParent(vpath)
		for _, e := range f.entries[f.key(nodeID, parent)] {
			if e.Name == name {
				return e, true, nil
			}
		}
		return files.NodeEntry{}, false, nil
	}()
	if err != nil || !ok {
		return nil, files.NodeEntry{}, stderrors.New("not found")
	}
	body, ok := f.content[vpath]
	if !ok {
		return nil, files.NodeEntry{}, stderrors.New("no content")
	}
	return io.NopCloser(strings.NewReader(body)), ne, nil
}

func splitParent(vpath string) (string, string) {
	i := strings.LastIndexByte(vpath, '/')
	if i <= 0 {
		return "/", strings.TrimPrefix(vpath, "/")
	}
	return vpath[:i], vpath[i+1:]
}

type davEnv struct {
	t          *testing.T
	ctx        context.Context
	clock      *platform.FakeClock
	cfg        *config.Config
	st         *store.Store
	files      *files.Service
	core       *core.App
	pr         *principals.Service
	nodeFS     *fakeNodeFS
	alicePass  string
	bobPass    string
	aliceToken string
	bobToken   string
}

type davEnvOpts struct {
	cfg     func(*config.Config)
	nodeFS  files.NodeFS
	nodeTTL time.Duration
	nodeTO  time.Duration
	noSeed  bool
}

func newDAVEnv(t *testing.T, mods ...func(*davEnvOpts)) *davEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	cfg := config.Default()
	cfg.PublicURL = "https://suzume.example"
	opt := &davEnvOpts{}
	for _, m := range mods {
		m(opt)
	}
	if opt.cfg != nil {
		opt.cfg(cfg)
	}
	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	now := clock.Now().Unix()
	principalsSeed := []store.Principal{
		{ID: "owner_1", Kind: "owner", Name: "alice", Status: "active", IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now},
		{ID: "ai_2", Kind: "ai", Name: "bob", Status: "active", CreatedAt: now, UpdatedAt: now},
		{ID: "node_ok", Kind: "node", Name: "node-ok", Status: "active", CreatedAt: now, UpdatedAt: now},
		{ID: "node_hidden", Kind: "node", Name: "node-hidden", Status: "active", CreatedAt: now, UpdatedAt: now},
	}
	for _, p := range principalsSeed {
		if err := st.CreatePrincipal(ctx, p); err != nil && !store.IsKind(err, store.KindConstraint) {
			t.Fatalf("CreatePrincipal(%s): %v", p.ID, err)
		}
	}
	// Re-insert with exact IDs: CreatePrincipal may generate/override? It stores the given row.
	_ = principalsSeed
	grant := func(id, rules string) {
		if _, changed, err := st.PutPrincipalGrants(ctx, store.PrincipalGrants{
			PrincipalID: id, RulesJSON: rules, UpdatedAt: now,
		}, `"1"`); err != nil || !changed {
			t.Fatalf("PutPrincipalGrants(%s): %v", id, err)
		}
	}
	if !opt.noSeed {
		grant("owner_1", `[{"resource":"server_file.read","pattern":"/server/**","effect":"allow"},{"resource":"node_file.read","pattern":"/nodes/**","effect":"allow"}]`)
		grant("ai_2", `[{"resource":"server_file.read","pattern":"/server/docs/**","effect":"allow"},{"resource":"node_file.read","pattern":"/nodes/node_ok/**","effect":"allow"}]`)
		// Global deny_paths guardrail.
		cur, _ := st.ConfigDocGet(ctx, "guardrails")
		if _, err := st.ConfigDocPut(ctx, "guardrails", `{"deny_paths":["/server/secret/**","/nodes/node_ok/c/private/**"],"command_rules":[]}`, cur.ETag, "test", now); err != nil {
			t.Fatalf("ConfigDocPut guardrails: %v", err)
		}
		// Active nodes with one declared mount each.
		if err := st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
			for _, id := range []string{"node_ok", "node_hidden"} {
				if _, err := tx.Exec(ctx, `INSERT INTO nodes (node_id, name, verified_protocol_major, verified_protocol_minor, verified_protocol_patch, status, paired_at)
					VALUES (?, ?, 0, 2, 0, 'active', ?)`, id, id, now); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `INSERT INTO node_mounts (node_id, mount, path_style, case_sensitive, access, supports_if_match, supports_symlinks, declared_at)
					VALUES (?, '/c', 'posix', 1, 'ro', 1, 0, ?)`, id, now); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("seed nodes: %v", err)
		}
	}
	kek, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{Path: t.TempDir() + "/master.key", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK: %v", err)
	}
	t.Cleanup(kek.Zero)
	if _, err := st.InitKeysAndSecrets(ctx, kek, clock.Now()); err != nil {
		t.Fatalf("InitKeysAndSecrets: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	salt := bytes.Repeat([]byte{0x5a}, 32)
	csvc, err := consoleauth.NewService(consoleauth.Options{Store: st, Config: cfg, Clock: clock, KEK: kek, IPHashSalt: salt, Logger: logger})
	if err != nil {
		t.Fatalf("consoleauth.NewService: %v", err)
	}
	oauthSvc, err := oauth.NewService(oauth.Options{
		Store: st, Config: cfg, Clock: clock,
		Secrets: oauth.Secrets{CodeHMAC: bytes.Repeat([]byte{0x33}, 32)},
		Logger:  logger,
	})
	if err != nil {
		t.Fatalf("oauth.NewService: %v", err)
	}
	prSvc := principals.NewService(st, clock)
	eng := authz.New(st, clock)
	var nodeFS files.NodeFS
	if opt.nodeFS != nil {
		nodeFS = opt.nodeFS
	}
	filesSvc, err := files.New(files.Options{
		Store: st, Clock: clock, Authz: eng, Config: cfg, IPHashSalt: salt, Trust: cfg.ProxyTrust(),
		NodeFS: nodeFS, NodeTimeout: opt.nodeTO, NodeCacheTTL: opt.nodeTTL,
	})
	if err != nil {
		t.Fatalf("files.New: %v", err)
	}
	app, err := core.New(core.Options{
		OAuth: oauthSvc, Principals: prSvc, ConsoleAuth: csvc, Auditor: audit.NewRecorder(clock),
		Clock: clock, Logger: logger, Authz: eng, Store: st, Files: filesSvc,
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	e := &davEnv{t: t, ctx: ctx, clock: clock, cfg: cfg, st: st, files: filesSvc, core: app, pr: prSvc}
	if !opt.noSeed {
		alice, perr := prSvc.IssueDAVAppPassword(ctx, principals.DAVAppPasswordIssueInput{PrincipalID: "owner_1", Label: "alice-laptop"})
		if perr != nil {
			t.Fatalf("IssueDAVAppPassword alice: %v", perr)
		}
		bob, perr := prSvc.IssueDAVAppPassword(ctx, principals.DAVAppPasswordIssueInput{PrincipalID: "ai_2", Label: "bob-phone"})
		if perr != nil {
			t.Fatalf("IssueDAVAppPassword bob: %v", perr)
		}
		e.alicePass, e.bobPass = alice.Password, bob.Password
		e.aliceToken, e.bobToken = alice.ID, bob.ID
	}
	if opt.nodeFS != nil {
		if f, ok := opt.nodeFS.(*fakeNodeFS); ok {
			e.nodeFS = f
		}
	}
	return e
}

func (e *davEnv) router() http.Handler {
	e.t.Helper()
	r := httpapi.NewRouter(httpapi.Options{Config: e.cfg, Clock: e.clock})
	if err := Register(r, Options{Config: e.cfg, Clock: e.clock, Core: e.core}); err != nil {
		e.t.Fatalf("Register: %v", err)
	}
	return r.Handler()
}

func basicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func (e *davEnv) do(method, target, auth string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, "https://suzume.example"+target, bytes.NewReader(body))
	req.RemoteAddr = "203.0.113.50:5555"
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.router().ServeHTTP(rec, req)
	return rec
}

func (e *davEnv) alice() string { return basicHeader("alice", e.alicePass) }
func (e *davEnv) bob() string   { return basicHeader("bob", e.bobPass) }

func (e *davEnv) write(path, content string) files.File {
	e.t.Helper()
	f, er := e.files.WriteFile(e.ctx, files.WriteInput{PrincipalID: "owner_1", Path: path, Content: []byte(content)})
	if er != nil {
		e.t.Fatalf("WriteFile(%s): %v", path, er)
	}
	return f
}

func checkDAVSecurityHeaders(t *testing.T, label string, h http.Header) {
	t.Helper()
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("%s: X-Content-Type-Options = %q, want nosniff", label, got)
	}
	if got := h.Get("Content-Security-Policy"); got != "sandbox" {
		t.Errorf("%s: Content-Security-Policy = %q, want sandbox", label, got)
	}
}

func TestDAVOptionsAndWriteMethods(t *testing.T) {
	e := newDAVEnv(t)

	// OPTIONS without credentials is refused.
	rec := e.do(http.MethodOptions, "/dav/", "", nil, nil)
	if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("anonymous OPTIONS = %d %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	rec = e.do(http.MethodOptions, "/dav/", e.alice(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("OPTIONS = %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("DAV"); got != "1" {
		t.Errorf("OPTIONS DAV = %q, want 1", got)
	}
	if allow := rec.Header().Get("Allow"); !strings.Contains(allow, "PROPFIND") || !strings.Contains(allow, "GET") || !strings.Contains(allow, "HEAD") || !strings.Contains(allow, "OPTIONS") {
		t.Errorf("OPTIONS Allow = %q", allow)
	}
	checkDAVSecurityHeaders(t, "OPTIONS", rec.Header())

	// Write methods and PROPPATCH/LOCK/UNLOCK are 405 SV_DAV301 with Allow.
	for _, method := range []string{http.MethodPut, http.MethodPost, http.MethodDelete, http.MethodPatch, "PROPPATCH", "LOCK", "UNLOCK", "MKCOL", "COPY", "MOVE", "REPORT"} {
		rec := e.do(method, "/dav/server/a.txt", e.alice(), []byte("x"), nil)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405 (%s)", method, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"code":"SV_DAV301"`) {
			t.Errorf("%s body = %s, want SV_DAV301", method, rec.Body.String())
		}
		allow := rec.Header().Get("Allow")
		for _, m := range []string{"OPTIONS", "PROPFIND", "GET", "HEAD"} {
			if !strings.Contains(allow, m) {
				t.Errorf("%s Allow = %q, missing %s", method, allow, m)
			}
		}
		checkDAVSecurityHeaders(t, method, rec.Header())
	}
}

func TestDAVDepthInfinityBodyLimitAndXXE(t *testing.T) {
	e := newDAVEnv(t)
	e.write("/server/a.txt", "a")

	propfind := func(depth string, body string) *httptest.ResponseRecorder {
		h := map[string]string{"Content-Type": "application/xml; charset=utf-8"}
		if depth != "-" {
			h["Depth"] = depth
		}
		return e.do("PROPFIND", "/dav/server/", e.alice(), []byte(body), h)
	}

	// Depth: infinity (and absent Depth, which defaults to infinity) -> 403.
	for _, d := range []string{"infinity", "Infinity", "-"} {
		rec := propfind(d, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("Depth %q status = %d, want 403 (%s)", d, rec.Code, rec.Body.String())
		}
	}
	// Depth 0 and 1 are accepted.
	rec := propfind("0", "")
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("Depth 0 = %d %s", rec.Code, rec.Body.String())
	}
	checkDAVSecurityHeaders(t, "PROPFIND", rec.Header())
	rec = propfind("1", `<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>`)
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "<D:href>/dav/server/a.txt</D:href>") {
		t.Fatalf("Depth 1 = %d %s", rec.Code, rec.Body.String())
	}
	// Specific prop request returns only the requested properties.
	rec = e.do("PROPFIND", "/dav/server/a.txt", e.alice(), []byte(`<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/><D:getcontentlength/></D:prop></D:propfind>`), map[string]string{"Depth": "0"})
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "<D:getcontentlength>1</D:getcontentlength>") || strings.Contains(rec.Body.String(), "getetag") {
		t.Fatalf("prop request = %d %s", rec.Code, rec.Body.String())
	}

	// Body over 64 KiB: rejected with 413 SV_REQ501 (both declared length and
	// chunked/unknown length).
	big := []byte(`<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>` + strings.Repeat(" ", 70*1024))
	rec = e.do("PROPFIND", "/dav/server/", e.alice(), big, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), `"code":"SV_REQ501"`) {
		t.Fatalf("oversize PROPFIND = %d %s, want 413 SV_REQ501", rec.Code, rec.Body.String())
	}
	// Chunked (unknown ContentLength): the handler MaxBytesReader enforces it.
	req := httptest.NewRequest("PROPFIND", "https://suzume.example/dav/server/", bytes.NewReader(big))
	req.ContentLength = -1
	req.RemoteAddr = "203.0.113.50:5555"
	req.Header.Set("Authorization", e.alice())
	req.Header.Set("Depth", "1")
	rec = httptest.NewRecorder()
	e.router().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), `"code":"SV_REQ501"`) {
		t.Fatalf("chunked oversize PROPFIND = %d %s, want 413 SV_REQ501", rec.Code, rec.Body.String())
	}

	// XXE payload: external entity referencing a readable file must never be
	// resolved or echoed; DOCTYPE/DTD is rejected outright.
	xxe := `<?xml version="1.0"?>
<!DOCTYPE propfind [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<propfind xmlns="DAV:"><prop><displayname>&xxe;</displayname></prop></propfind>`
	rec = propfind("0", xxe)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"SV_REQ101"`) {
		t.Fatalf("XXE body = %d %s, want 400 SV_REQ101", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "root:") || strings.Contains(rec.Body.String(), "/bin/") {
		t.Fatalf("XXE response leaked file content: %s", rec.Body.String())
	}
	// DTD even without an entity use is rejected.
	rec = propfind("0", `<?xml version="1.0"?><!DOCTYPE propfind><propfind xmlns="DAV:"><allprop/></propfind>`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("DOCTYPE rejected = %d, want 400", rec.Code)
	}
	// Custom (internal) entity without DOCTYPE cannot expand either.
	rec = propfind("0", `<propfind xmlns="DAV:"><prop><displayname>&custom;</displayname></prop></propfind>`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown entity = %d, want 400", rec.Code)
	}
	// Non-UTF-8 charset declaration is refused.
	rec = propfind("0", `<?xml version="1.0" encoding="ISO-8859-1"?><propfind xmlns="DAV:"><allprop/></propfind>`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("non-UTF-8 charset = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}
	// Wrong root element is refused.
	rec = propfind("0", `<other xmlns="DAV:"/>`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong root = %d, want 400", rec.Code)
	}
	// Malformed XML is refused.
	rec = propfind("0", `<propfind xmlns="DAV:"><prop>`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed XML = %d, want 400", rec.Code)
	}
}

func seedNodeEntries() *fakeNodeFS {
	return &fakeNodeFS{
		entries: map[string][]files.NodeEntry{
			"node_ok|/nodes/node_ok/c": {
				{Name: "docs", IsDir: true},
				{Name: "notes.txt", Size: 10, ModTime: 1798513200, MimeType: "text/plain; charset=utf-8", ETag: `"n1"`},
				{Name: "private", IsDir: true},
				{Name: "desktop.ini", Size: 3, ModTime: 1798513200, MimeType: "text/plain"},
				{Name: "._notes.txt", Size: 4, ModTime: 1798513200, MimeType: "application/octet-stream"},
			},
			"node_ok|/nodes/node_ok/c/docs": {
				{Name: "report.txt", Size: 6, ModTime: 1798513200, MimeType: "text/plain; charset=utf-8", ETag: `"r1"`},
			},
			"node_ok|/nodes/node_ok/c/private": {
				{Name: "x.txt", Size: 1, ModTime: 1798513200, MimeType: "text/plain"},
			},
		},
		content: map[string]string{
			"/nodes/node_ok/c/notes.txt":       "hello node",
			"/nodes/node_ok/c/docs/report.txt": "report",
			"/nodes/node_ok/c/private/x.txt":   "x",
		},
	}
}

func TestDAVAuthorizationNonLeakAndParentListing(t *testing.T) {
	fs := seedNodeEntries()
	e := newDAVEnv(t, func(o *davEnvOpts) { o.nodeFS = fs })
	e.write("/server/public/a.txt", "public-a")
	e.write("/server/secret/b.txt", "secret-b")
	e.write("/server/docs/c.txt", "docs-c")
	e.write("/server/page.html", "<html><script>alert(1)</script></html>")
	e.write("/server/pic.png", "\x89PNG\r\n\x1a\nrest")

	// A mail attachment (not a files-table entry) must never appear in /dav/.
	origin := e.write("/server/origin.txt", "att")
	if err := e.st.WithDomainTx(e.ctx, func(tx *store.DomainTx) error {
		_, err := tx.Exec(e.ctx, `INSERT INTO attachments (id, owner_id, blob_sha256, filename, mime_type, size, created_at)
			VALUES ('att_1', 'owner_1', ?, 'mail-attachment.txt', 'text/plain', 4, 1)`, origin.BlobSHA256)
		return err
	}); err != nil {
		t.Fatalf("seed attachment: %v", err)
	}

	// --- Alice: deny_paths blocks /server/secret/** even though her grant is
	// /server/**; parent PROPFIND must not list it and direct access is 403
	// SV_DAV201 with no path / rule / node_id in detail.
	rec := e.do("PROPFIND", "/dav/server/", e.alice(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("alice PROPFIND /dav/server = %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"/dav/server/public/", "/dav/server/docs/", "/dav/server/page.html", "/dav/server/pic.png"} {
		if !strings.Contains(body, want) {
			t.Errorf("alice PROPFIND missing %s: %s", want, body)
		}
	}
	for _, hidden := range []string{"secret", "b.txt", "mail-attachment", "desktop.ini", "._"} {
		if strings.Contains(body, hidden) {
			t.Errorf("alice PROPFIND leaked %q: %s", hidden, body)
		}
	}
	// Root listing contains server and nodes (alice has both grants).
	rec = e.do("PROPFIND", "/dav/", e.alice(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "/dav/server/") || !strings.Contains(rec.Body.String(), "/dav/nodes/") {
		t.Fatalf("alice PROPFIND root = %d %s", rec.Code, rec.Body.String())
	}

	rec = e.do(http.MethodGet, "/dav/server/secret/b.txt", e.alice(), nil, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SV_DAV201"`) {
		t.Fatalf("alice denied GET = %d %s, want 403 SV_DAV201", rec.Code, rec.Body.String())
	}
	checkDAVSecurityHeaders(t, "403", rec.Header())
	for _, leak := range []string{"secret", "b.txt", "/server", "deny_paths", "guardrails", "node_"} {
		if strings.Contains(strings.ToLower(rec.Body.String()), strings.ToLower(leak)) {
			t.Errorf("403 SV_DAV201 detail leaked %q: %s", leak, rec.Body.String())
		}
	}
	if strings.Contains(rec.Body.String(), "detail") && !strings.Contains(rec.Body.String(), "access to this WebDAV path is denied") {
		t.Errorf("unexpected detail in 403: %s", rec.Body.String())
	}
	// PROPFIND on the denied path is 403 too.
	rec = e.do("PROPFIND", "/dav/server/secret/", e.alice(), nil, map[string]string{"Depth": "0"})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SV_DAV201"`) {
		t.Fatalf("alice denied PROPFIND = %d %s", rec.Code, rec.Body.String())
	}
	// Attachment path is simply absent from the virtual tree (404).
	rec = e.do(http.MethodGet, "/dav/server/mail-attachment.txt", e.alice(), nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("attachment GET = %d, want 404", rec.Code)
	}

	// --- Bob: granted only /server/docs/** and /nodes/node_ok/**.
	rec = e.do("PROPFIND", "/dav/", e.bob(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("bob PROPFIND root = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "/dav/server/") {
		t.Errorf("bob root PROPFIND listed /dav/server/ outside his filter: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "/dav/nodes/") {
		t.Errorf("bob root PROPFIND missing /dav/nodes/: %s", rec.Body.String())
	}
	// Direct access outside bob's grants: 403 SV_DAV201 minimal detail.
	for _, target := range []string{"/dav/server/public/a.txt", "/dav/server/secret/b.txt", "/dav/server/"} {
		rec := e.do(http.MethodGet, target, e.bob(), nil, nil)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SV_DAV201"`) {
			t.Fatalf("bob GET %s = %d %s, want 403 SV_DAV201", target, rec.Code, rec.Body.String())
		}
		for _, leak := range []string{"public", "a.txt", "secret", "/server/", "node_", "deny_paths"} {
			if strings.Contains(rec.Body.String(), leak) {
				t.Errorf("bob 403 for %s leaked %q: %s", target, leak, rec.Body.String())
			}
		}
	}
	// Bob's allowed subtree works.
	rec = e.do(http.MethodGet, "/dav/server/docs/c.txt", e.bob(), nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "docs-c" {
		t.Fatalf("bob allowed GET = %d %q", rec.Code, rec.Body.String())
	}
	rec = e.do("PROPFIND", "/dav/server/docs/", e.bob(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "/dav/server/docs/c.txt") {
		t.Fatalf("bob PROPFIND docs = %d %s", rec.Code, rec.Body.String())
	}

	// --- Node listing: bob sees node_ok (granted) but never node_hidden.
	rec = e.do("PROPFIND", "/dav/nodes/", e.bob(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("bob PROPFIND /dav/nodes = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "/dav/nodes/node_ok/") {
		t.Errorf("bob node list missing node_ok: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "node_hidden") {
		t.Errorf("bob node list leaked ungranted node_hidden: %s", rec.Body.String())
	}
	// Direct access to the ungranted node is 403 SV_DAV201 without node_id.
	rec = e.do(http.MethodGet, "/dav/nodes/node_hidden/c/", e.bob(), nil, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SV_DAV201"`) {
		t.Fatalf("bob GET ungranted node = %d %s, want 403 SV_DAV201", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "node_hidden") || strings.Contains(rec.Body.String(), "/nodes/") {
		t.Errorf("403 leaked node_id/path: %s", rec.Body.String())
	}
	// The ungranted node's mount path is not listed either.
	rec = e.do("PROPFIND", "/dav/nodes/node_hidden/c/", e.bob(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SV_DAV201"`) {
		t.Fatalf("bob PROPFIND ungranted node = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "node_hidden") {
		t.Errorf("PROPFIND 403 leaked node_id: %s", rec.Body.String())
	}

	// --- Node files: allowed entries are listed, deny_paths/private and noise
	// files are hidden; direct access to the denied node path is 403 minimal.
	rec = e.do("PROPFIND", "/dav/nodes/node_ok/c/", e.bob(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("bob PROPFIND node mount = %d %s", rec.Code, rec.Body.String())
	}
	nb := rec.Body.String()
	for _, want := range []string{"/dav/nodes/node_ok/c/docs/", "/dav/nodes/node_ok/c/notes.txt"} {
		if !strings.Contains(nb, want) {
			t.Errorf("node PROPFIND missing %s: %s", want, nb)
		}
	}
	for _, hidden := range []string{"private", "desktop.ini", "._notes.txt"} {
		if strings.Contains(nb, hidden) {
			t.Errorf("node PROPFIND leaked %q: %s", hidden, nb)
		}
	}
	rec = e.do(http.MethodGet, "/dav/nodes/node_ok/c/private/x.txt", e.bob(), nil, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SV_DAV201"`) {
		t.Fatalf("node denied GET = %d %s, want 403 SV_DAV201", rec.Code, rec.Body.String())
	}
	for _, leak := range []string{"private", "x.txt", "node_ok", "/nodes/", "deny_paths"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Errorf("node 403 leaked %q: %s", leak, rec.Body.String())
		}
	}
	// Allowed node file GET streams content through NodeFS.
	rec = e.do(http.MethodGet, "/dav/nodes/node_ok/c/notes.txt", e.bob(), nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "hello node" {
		t.Fatalf("node GET = %d %q", rec.Code, rec.Body.String())
	}
	checkDAVSecurityHeaders(t, "node GET", rec.Header())
	// Noise files are not reachable directly either.
	rec = e.do(http.MethodGet, "/dav/nodes/node_ok/c/desktop.ini", e.bob(), nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("desktop.ini GET = %d, want 404", rec.Code)
	}
	// Denial is recorded in the audit log without path or node_id.
	var auditCount int
	if err := e.st.WithDomainTx(e.ctx, func(tx *store.DomainTx) error {
		return tx.Query(e.ctx, `SELECT detail_json FROM audit_logs WHERE action = ?`, []any{audit.ActionDAVAccessDenied}, func(scan func(dest ...any) error) error {
			var d string
			if err := scan(&d); err != nil {
				return err
			}
			auditCount++
			if strings.Contains(d, "secret") || strings.Contains(d, "node_hidden") || strings.Contains(d, "private") {
				t.Errorf("audit detail leaked path/node: %s", d)
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if auditCount == 0 {
		t.Errorf("no dav.access_denied audit record written")
	}
}

func TestDAVGetHeadersAndHTMLAttachment(t *testing.T) {
	e := newDAVEnv(t)
	e.write("/server/note.txt", "plain")
	e.write("/server/page.html", "<html><script>alert(1)</script></html>")
	e.write("/server/pic.png", "\x89PNG\r\n\x1a\nrest")

	rec := e.do(http.MethodGet, "/dav/server/note.txt", e.alice(), nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "plain" {
		t.Fatalf("GET note = %d %q", rec.Code, rec.Body.String())
	}
	checkDAVSecurityHeaders(t, "GET", rec.Header())

	rec = e.do(http.MethodGet, "/dav/server/page.html", e.alice(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET html = %d", rec.Code)
	}
	checkDAVSecurityHeaders(t, "GET html", rec.Header())
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
		t.Errorf("HTML Content-Disposition = %q, want attachment", cd)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("HTML Content-Type = %q", ct)
	}

	rec = e.do(http.MethodGet, "/dav/server/pic.png", e.alice(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET png = %d", rec.Code)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "inline") {
		t.Errorf("PNG Content-Disposition = %q, want inline", cd)
	}

	// GET on a collection returns a filtered plain-text attachment listing.
	rec = e.do(http.MethodGet, "/dav/server/", e.alice(), nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "note.txt") || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("GET collection = %d %q", rec.Code, rec.Body.String())
	}
	checkDAVSecurityHeaders(t, "GET collection", rec.Header())
	// HEAD on a file has no body.
	rec = e.do(http.MethodHead, "/dav/server/note.txt", e.alice(), nil, nil)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD = %d body=%q", rec.Code, rec.Body.String())
	}
	// Unknown path -> 404.
	rec = e.do(http.MethodGet, "/dav/nowhere", e.alice(), nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown GET = %d, want 404", rec.Code)
	}
	// files.webdav_enabled=false -> 403 SV_AUT204.
	e.cfg.Files.WebDAVEnabled = false
	rec = e.do(http.MethodOptions, "/dav/", e.alice(), nil, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SV_AUT204"`) {
		t.Fatalf("dav disabled = %d %s, want 403 SV_AUT204", rec.Code, rec.Body.String())
	}
}

func TestDAVBasicAuthHTTPSRateLimitAndNoBearer(t *testing.T) {
	e := newDAVEnv(t)

	// Plain HTTP is refused (HTTPS required), even with valid credentials.
	req := httptest.NewRequest(http.MethodOptions, "http://suzume.example/dav/", nil)
	req.RemoteAddr = "203.0.113.50:5555"
	req.Header.Set("Authorization", e.alice())
	req.Header.Set("X-Forwarded-Proto", "https") // untrusted peer: ignored
	rec := httptest.NewRecorder()
	e.router().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("plain HTTP = %d %s, want 403", rec.Code, rec.Body.String())
	}

	// Bearer tokens (OAuth / principal tokens) are never accepted on /dav/.
	apiTok, perr := e.pr.IssueToken(e.ctx, "owner_1", principals.TokenIssueInput{Audience: "api", Scope: "files"})
	if perr != nil {
		t.Fatalf("IssueToken api: %v", perr)
	}
	rec = e.do(http.MethodOptions, "/dav/", "Bearer "+apiTok.Token, nil, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SV_AUT202"`) {
		t.Fatalf("Bearer on /dav/ = %d %s, want 403 SV_AUT202", rec.Code, rec.Body.String())
	}
	// A non-DAV static bearer token (aud=api) is also refused as Bearer.
	// Console session cookie alone is never accepted: 401 Basic challenge.
	req = httptest.NewRequest(http.MethodOptions, "https://suzume.example/dav/", nil)
	req.RemoteAddr = "203.0.113.50:5555"
	req.Header.Set("Cookie", "__Host-suzume_session=whatever")
	rec = httptest.NewRecorder()
	e.router().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Fatalf("cookie-only /dav/ = %d %q, want 401 Basic", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// Wrong password -> 401 SV_OAU201 + Basic challenge.
	bad := basicHeader("alice", "wrong-password")
	for i := 0; i < 4; i++ {
		rec = e.do(http.MethodOptions, "/dav/", bad, nil, nil)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"code":"SV_OAU201"`) {
			t.Fatalf("bad password #%d = %d %s, want 401 SV_OAU201", i+1, rec.Code, rec.Body.String())
		}
	}
	// 5th failure locks the (username, IP) and (IP) buckets; the next attempt
	// (even with the correct password) is 429 SV_SYS501 with Retry-After.
	rec = e.do(http.MethodOptions, "/dav/", bad, nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("5th bad password = %d, want 401", rec.Code)
	}
	rec = e.do(http.MethodOptions, "/dav/", e.alice(), nil, nil)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), `"code":"SV_SYS501"`) {
		t.Fatalf("locked correct password = %d %s, want 429 SV_SYS501", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Errorf("429 missing Retry-After")
	}
	// The lock is recorded in auth_failures kind dav_basic on both axes, and
	// the failed attempts are counted in rate_counters.
	var failures, counters int
	if err := e.st.WithDomainTx(e.ctx, func(tx *store.DomainTx) error {
		if err := tx.Query(e.ctx, `SELECT bucket FROM auth_failures WHERE kind = 'dav_basic'`, nil, func(scan func(dest ...any) error) error {
			var b string
			if err := scan(&b); err != nil {
				return err
			}
			failures++
			if !strings.HasPrefix(b, "dav_basic|ip|") && !strings.HasPrefix(b, "dav_basic|user|") {
				t.Errorf("unexpected bucket %q", b)
			}
			return nil
		}); err != nil {
			return err
		}
		return tx.Query(e.ctx, `SELECT bucket FROM rate_counters WHERE bucket LIKE 'dav.basic.fail:%'`, nil, func(scan func(dest ...any) error) error {
			counters++
			var b string
			return scan(&b)
		})
	}); err != nil {
		t.Fatalf("query auth_failures: %v", err)
	}
	if failures < 2 {
		t.Errorf("auth_failures dav_basic rows = %d, want both (IP) and (username, IP) axes", failures)
	}
	if counters == 0 {
		t.Errorf("rate_counters has no dav.basic.fail bucket")
	}
	// After the lock expires (clock advances past 60 s), auth works again.
	e.clock.Advance(61 * time.Second)
	rec = e.do(http.MethodOptions, "/dav/", e.alice(), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("after lock expiry = %d %s, want 200", rec.Code, rec.Body.String())
	}

	// (IP) axis only: 5 failures with different usernames from one IP lock the
	// IP bucket even for a valid user.
	other := newDAVEnv(t)
	for i := 0; i < 5; i++ {
		u := basicHeader("ghost"+string(rune('a'+i)), "nope")
		rec := other.do(http.MethodOptions, "/dav/", u, nil, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("ghost #%d = %d, want 401", i+1, rec.Code)
		}
	}
	rec = other.do(http.MethodOptions, "/dav/", other.alice(), nil, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("IP-axis lock = %d %s, want 429", rec.Code, rec.Body.String())
	}
}

func TestDAVNodeOfflineTimeoutAndCache(t *testing.T) {
	// No NodeFS wired: mount dirs list, node files are 503 SV_SYS901.
	off := newDAVEnv(t)
	rec := off.do("PROPFIND", "/dav/nodes/node_ok/c/", off.alice(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("offline PROPFIND mount = %d %s", rec.Code, rec.Body.String())
	}
	rec = off.do(http.MethodGet, "/dav/nodes/node_ok/c/notes.txt", off.alice(), nil, nil)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"code":"SV_SYS901"`) {
		t.Fatalf("offline node GET = %d %s, want 503 SV_SYS901", rec.Code, rec.Body.String())
	}

	// Slow node: a List longer than the short timeout is cut off; PROPFIND
	// still answers 207 (empty listing) instead of hanging.
	fs := seedNodeEntries()
	fs.delay = 400 * time.Millisecond
	slow := newDAVEnv(t, func(o *davEnvOpts) {
		o.nodeFS = fs
		o.nodeTO = 50 * time.Millisecond
		o.nodeTTL = 15 * time.Second
	})
	start := time.Now()
	rec = slow.do("PROPFIND", "/dav/nodes/node_ok/c/", slow.alice(), nil, map[string]string{"Depth": "1"})
	elapsed := time.Since(start)
	if rec.Code != http.StatusMultiStatus {
		t.Fatalf("slow node PROPFIND = %d %s", rec.Code, rec.Body.String())
	}
	if elapsed > 350*time.Millisecond {
		t.Fatalf("slow node PROPFIND took %v, want it cut off by the short timeout", elapsed)
	}
	if strings.Contains(rec.Body.String(), "notes.txt") {
		t.Errorf("slow node listed uncached entries: %s", rec.Body.String())
	}

	// Cache: once a listing succeeded it is served from cache without calling
	// NodeFS again inside the TTL, and a later NodeFS error falls back to the
	// stale cached listing.
	fast := seedNodeEntries()
	cacheEnv := newDAVEnv(t, func(o *davEnvOpts) {
		o.nodeFS = fast
		o.nodeTO = 2 * time.Second
		o.nodeTTL = 15 * time.Second
	})
	rec = cacheEnv.do("PROPFIND", "/dav/nodes/node_ok/c/", cacheEnv.alice(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "notes.txt") {
		t.Fatalf("cache first PROPFIND = %d %s", rec.Code, rec.Body.String())
	}
	fast.mu.Lock()
	callsAfterFirst := fast.listCalls
	fast.listErr = stderrors.New("node went offline")
	fast.mu.Unlock()
	rec = cacheEnv.do("PROPFIND", "/dav/nodes/node_ok/c/", cacheEnv.alice(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "notes.txt") {
		t.Fatalf("cached PROPFIND = %d %s", rec.Code, rec.Body.String())
	}
	fast.mu.Lock()
	callsAfterCached := fast.listCalls
	fast.mu.Unlock()
	if callsAfterCached != callsAfterFirst {
		t.Errorf("cache hit called NodeFS.List again (%d -> %d)", callsAfterFirst, callsAfterCached)
	}
	// After the TTL expires the listing is re-fetched; with NodeFS failing the
	// stale listing is still served (offline fallback).
	cacheEnv.clock.Advance(20 * time.Second)
	rec = cacheEnv.do("PROPFIND", "/dav/nodes/node_ok/c/", cacheEnv.alice(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "notes.txt") {
		t.Fatalf("stale fallback PROPFIND = %d %s", rec.Code, rec.Body.String())
	}
	fast.mu.Lock()
	afterStale := fast.listCalls
	fast.mu.Unlock()
	if afterStale == callsAfterCached {
		t.Errorf("expired cache did not re-fetch NodeFS.List")
	}
}
