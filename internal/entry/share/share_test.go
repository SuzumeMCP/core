package share

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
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

type shareEnv struct {
	t     *testing.T
	ctx   context.Context
	clock *platform.FakeClock
	cfg   *config.Config
	st    *store.Store
	files *files.Service
	core  *core.App
}

func newShareEnv(t *testing.T) *shareEnv {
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
		ID: "owner_1", Kind: "owner", Name: "owner", Status: "active", IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal: %v", err)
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
	filesSvc, err := files.New(files.Options{
		Store: st, Clock: clock, Authz: eng, Config: cfg,
		IPHashSalt: salt, Trust: cfg.ProxyTrust(),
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
	return &shareEnv{t: t, ctx: ctx, clock: clock, cfg: cfg, st: st, files: filesSvc, core: app}
}

func (e *shareEnv) router() http.Handler {
	e.t.Helper()
	r := httpapi.NewRouter(httpapi.Options{Config: e.cfg, Clock: e.clock})
	if err := Register(r, Options{Config: e.cfg, Clock: e.clock, Core: e.core}); err != nil {
		e.t.Fatalf("Register: %v", err)
	}
	return r.Handler()
}

func (e *shareEnv) write(path, content string) files.File {
	e.t.Helper()
	f, er := e.files.WriteFile(e.ctx, files.WriteInput{PrincipalID: "owner_1", Path: path, Content: []byte(content)})
	if er != nil {
		e.t.Fatalf("WriteFile(%s): %v", path, er)
	}
	return f
}

func (e *shareEnv) share(fileID string, maxHits int, ttl int64) files.ShareView {
	e.t.Helper()
	sh, er := e.files.CreateShare(e.ctx, files.ShareCreateInput{FileID: fileID, MaxHits: maxHits, TTLSec: ttl, CreatedBy: "owner_1"})
	if er != nil {
		e.t.Fatalf("CreateShare: %v", er)
	}
	return sh
}

func (e *shareEnv) do(method, target string, headers map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, "https://suzume.example"+target, nil)
	req.RemoteAddr = "203.0.113.9:4321"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.router().ServeHTTP(rec, req)
	return rec
}

func (e *shareEnv) get(token string, headers map[string]string) *httptest.ResponseRecorder {
	return e.do(http.MethodGet, "/f/"+token, headers)
}

func (e *shareEnv) putSettings(doc string) {
	e.t.Helper()
	cur, err := e.st.ConfigDocGet(e.ctx, "settings")
	if err != nil {
		e.t.Fatalf("ConfigDocGet: %v", err)
	}
	if _, err := e.st.ConfigDocPut(e.ctx, "settings", doc, cur.ETag, "test", e.clock.Now().Unix()); err != nil {
		e.t.Fatalf("ConfigDocPut: %v", err)
	}
}

func (e *shareEnv) shareByID(id string) files.ShareView {
	e.t.Helper()
	sh, er := e.files.GetShare(e.ctx, id)
	if er != nil {
		e.t.Fatalf("GetShare: %v", er)
	}
	return sh
}

func (e *shareEnv) auditDetails(action string) []string {
	e.t.Helper()
	var out []string
	err := e.st.WithDomainTx(e.ctx, func(tx *store.DomainTx) error {
		return tx.Query(e.ctx, `SELECT detail_json FROM audit_logs WHERE action = ? ORDER BY id`, []any{action}, func(scan func(dest ...any) error) error {
			var d string
			if err := scan(&d); err != nil {
				return err
			}
			out = append(out, d)
			return nil
		})
	})
	if err != nil {
		e.t.Fatalf("query audit_logs: %v", err)
	}
	return out
}

func checkShareHeaders(t *testing.T, label string, h http.Header) {
	t.Helper()
	want := map[string]string{
		"Cache-Control":                "no-store",
		"X-Content-Type-Options":       "nosniff",
		"Content-Security-Policy":      "sandbox",
		"Referrer-Policy":              "no-referrer",
		"X-Frame-Options":              "DENY",
		"Cross-Origin-Resource-Policy": "same-origin",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s: header %s = %q, want %q", label, k, got, v)
		}
	}
}

func TestShareUnified404SameBodyAndAuditedReason(t *testing.T) {
	e := newShareEnv(t)
	f := e.write("/server/a.txt", "0123456789")

	valid := e.share(f.ID, 3, 3600)
	expired := e.share(f.ID, 3, 10)
	revoked := e.share(f.ID, 3, 3600)
	if _, er := e.files.RevokeShare(e.ctx, revoked.ID); er != nil {
		t.Fatalf("RevokeShare: %v", er)
	}
	exhausted := e.share(f.ID, 1, 3600)

	// Consume the single hit of the max_hits=1 link, then wait out the 30 s
	// window so the second GET is a new hit attempt (SV_SHR304 -> unified 404).
	if rec := e.get(exhausted.Token, nil); rec.Code != http.StatusOK {
		t.Fatalf("exhausted first GET = %d %s", rec.Code, rec.Body.String())
	}

	// Expire the TTL link.
	e.clock.Advance(31 * time.Second)

	cases := []struct {
		name  string
		token string
	}{
		{"unknown", "there-is-no-such-token"},
		{"expired", expired.Token},
		{"revoked", revoked.Token},
		{"exhausted", exhausted.Token},
	}
	var firstBody []byte
	var firstHeader http.Header
	for _, tc := range cases {
		rec := e.get(tc.token, nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s: status = %d, want 404 (%s)", tc.name, rec.Code, rec.Body.String())
		}
		checkShareHeaders(t, tc.name, rec.Header())
		if firstBody == nil {
			firstBody = append([]byte(nil), rec.Body.Bytes()...)
			firstHeader = rec.Header().Clone()
			continue
		}
		if !bytes.Equal(firstBody, rec.Body.Bytes()) {
			t.Fatalf("%s: body differs from the other refusals: %q vs %q", tc.name, rec.Body.String(), string(firstBody))
		}
		if rec.Header().Get("Content-Type") != firstHeader.Get("Content-Type") {
			t.Fatalf("%s: Content-Type = %q, want %q", tc.name, rec.Header().Get("Content-Type"), firstHeader.Get("Content-Type"))
		}
	}
	// The external body is the SV_SHR301 catalog JSON, identical for all cases.
	if !strings.Contains(string(firstBody), `"code":"SV_SHR301"`) {
		t.Fatalf("unified 404 body = %q, want the SV_SHR301 catalog JSON", string(firstBody))
	}
	// HEAD on a refused link is the same unified 404.
	rec := e.do(http.MethodHead, "/f/"+revoked.Token, nil)
	if rec.Code != http.StatusNotFound || !bytes.Equal(firstBody, rec.Body.Bytes()) {
		t.Fatalf("HEAD refused = %d %q, want 404 with the same body", rec.Code, rec.Body.String())
	}
	// The real reasons are distinguished in the audit log only.
	details := e.auditDetails(audit.ActionShareAccessDenied)
	joined := strings.Join(details, "\n")
	for _, code := range []string{"SV_SHR301", "SV_SHR302", "SV_SHR303", "SV_SHR304"} {
		if !strings.Contains(joined, code) {
			t.Errorf("audit log missing reason %s: %v", code, details)
		}
	}
	// The plaintext token never appears in the audit details.
	for _, tc := range cases {
		if tc.token != "there-is-no-such-token" && strings.Contains(joined, tc.token) {
			t.Errorf("audit log leaked a plaintext share token")
		}
	}
	_ = valid
}

func TestShareHeadersDispositionCRLFAndDl(t *testing.T) {
	e := newShareEnv(t)
	cases := []struct {
		path        string
		content     string
		wantDispo   string
		wantDlDispo string
	}{
		{"/server/page.html", "<html><script>alert(1)</script></html>", "attachment", "attachment"},
		{"/server/pic.svg", `<svg xmlns="http://www.w3.org/2000/svg"/>`, "attachment", "attachment"},
		{"/server/data.xml", `<?xml version="1.0"?><a/>`, "attachment", "attachment"},
		{"/server/app.js", "alert(1)", "attachment", "attachment"},
		{"/server/style.css", "body{}", "attachment", "attachment"},
		{"/server/blob.bin", "\x00\x01\x02\xff", "attachment", "attachment"},
		{"/server/pic.png", "\x89PNG\r\n\x1a\nrest", "inline", "attachment"},
		{"/server/clip.mp4", "\x00\x00\x00\x18ftypmp42", "inline", "attachment"},
		{"/server/sound.mp3", "ID3rest", "inline", "attachment"},
		{"/server/note.txt", "hello", "inline", "attachment"},
	}
	for _, tc := range cases {
		f := e.write(tc.path, tc.content)
		sh := e.share(f.ID, 3, 3600)
		rec := e.get(sh.Token, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: GET = %d %s", tc.path, rec.Code, rec.Body.String())
		}
		checkShareHeaders(t, tc.path, rec.Header())
		cd := rec.Header().Get("Content-Disposition")
		if !strings.HasPrefix(cd, tc.wantDispo+";") {
			t.Errorf("%s: Content-Disposition = %q, want prefix %q", tc.path, cd, tc.wantDispo)
		}
		if !strings.Contains(cd, "filename*=UTF-8''") {
			t.Errorf("%s: Content-Disposition lacks RFC 5987 filename*: %q", tc.path, cd)
		}
		if rec.Header().Get("Accept-Ranges") != "bytes" {
			t.Errorf("%s: Accept-Ranges = %q, want bytes", tc.path, rec.Header().Get("Accept-Ranges"))
		}
		if got := rec.Body.String(); got != tc.content {
			t.Errorf("%s: body = %q, want %q", tc.path, got, tc.content)
		}
		// ?dl=1 always forces attachment.
		dlRec := e.get(sh.Token+"?dl=1", map[string]string{"User-Agent": "dl-other"})
		if dlRec.Code != http.StatusOK {
			t.Fatalf("%s?dl=1: GET = %d %s", tc.path, dlRec.Code, dlRec.Body.String())
		}
		if cd := dlRec.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
			t.Errorf("%s?dl=1: Content-Disposition = %q, want attachment", tc.path, cd)
		}
	}

	// A file name containing CRLF must never reach the header verbatim.
	f := e.write("/server/crlf.txt", "crlf")
	if err := e.st.WithDomainTx(e.ctx, func(tx *store.DomainTx) error {
		_, err := tx.Exec(e.ctx, `UPDATE files SET name = ? WHERE id = ?`, "evil\r\nX-Injected: 1.txt", f.ID)
		return err
	}); err != nil {
		t.Fatalf("rename file: %v", err)
	}
	sh := e.share(f.ID, 3, 3600)
	rec := e.get(sh.Token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("CRLF file GET = %d %s", rec.Code, rec.Body.String())
	}
	cd := rec.Header().Get("Content-Disposition")
	if strings.ContainsAny(cd, "\r\n") {
		t.Fatalf("Content-Disposition contains CR/LF: %q", cd)
	}
	if got := rec.Header().Get("X-Injected"); got != "" {
		t.Fatalf("CRLF injected a header: %q", got)
	}
	if !strings.Contains(cd, "evilX-Injected: 1.txt") && !strings.Contains(cd, "evilX-Injected%3A%201.txt") {
		t.Errorf("sanitised filename missing from Content-Disposition: %q", cd)
	}

	// Unsupported method on /f/{token}: 405 with Allow and the six headers.
	rec = e.do(http.MethodPost, "/f/"+sh.Token, nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /f/ = %d, want 405", rec.Code)
	}
	checkShareHeaders(t, "405", rec.Header())
	if rec.Header().Get("Allow") != "GET, HEAD" {
		t.Errorf("405 Allow = %q, want GET, HEAD", rec.Header().Get("Allow"))
	}
}

func TestShareTwoLayerCountingHTTP(t *testing.T) {
	e := newShareEnv(t)
	// 4 bytes × max_hits 3 = 12 byte budget.
	f := e.write("/server/four.txt", "1234")
	sh := e.share(f.ID, 3, 3600)
	ua := func(v string) map[string]string { return map[string]string{"User-Agent": v} }

	// Same (token, IP, UA) inside 30 s: two GETs = 1 hit.
	if rec := e.get(sh.Token, ua("UA1")); rec.Code != http.StatusOK || rec.Body.String() != "1234" {
		t.Fatalf("GET UA1 = %d %q", rec.Code, rec.Body.String())
	}
	if rec := e.get(sh.Token, ua("UA1")); rec.Code != http.StatusOK {
		t.Fatalf("GET UA1 again = %d", rec.Code)
	}
	v := e.shareByID(sh.ID)
	if v.Hits != 1 || v.TransferredBytes != 8 {
		t.Fatalf("after same-window GETs: hits=%d bytes=%d, want 1/8", v.Hits, v.TransferredBytes)
	}

	// HEAD / 304 / 416 never count hits or bytes.
	for i := 0; i < 3; i++ {
		rec := e.do(http.MethodHead, "/f/"+sh.Token, ua("UA1"))
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Length") != "4" {
			t.Fatalf("HEAD = %d len=%q", rec.Code, rec.Header().Get("Content-Length"))
		}
		checkShareHeaders(t, "HEAD", rec.Header())
		if rec.Body.Len() != 0 {
			t.Fatalf("HEAD returned a body")
		}
	}
	etag := `"` + f.BlobSHA256 + `"`
	rec304 := e.get(sh.Token, map[string]string{"User-Agent": "UA1", "If-None-Match": etag})
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
		t.Fatalf("If-None-Match = %d body=%q, want 304", rec304.Code, rec304.Body.String())
	}
	checkShareHeaders(t, "304", rec304.Header())
	if rec304.Header().Get("ETag") != etag {
		t.Errorf("304 ETag = %q, want %q", rec304.Header().Get("ETag"), etag)
	}
	rec416 := e.get(sh.Token, map[string]string{"User-Agent": "UA1", "Range": "bytes=100-200"})
	if rec416.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("unsatisfiable Range = %d, want 416", rec416.Code)
	}
	if rec416.Header().Get("Content-Range") != "bytes */4" {
		t.Errorf("416 Content-Range = %q, want bytes */4", rec416.Header().Get("Content-Range"))
	}
	checkShareHeaders(t, "416", rec416.Header())
	v = e.shareByID(sh.ID)
	if v.Hits != 1 || v.TransferredBytes != 8 {
		t.Fatalf("HEAD/304/416 changed counters: hits=%d bytes=%d, want 1/8", v.Hits, v.TransferredBytes)
	}

	// Range 206 counts only the bytes actually sent.
	rec206 := e.get(sh.Token, map[string]string{"User-Agent": "UA1", "Range": "bytes=1-2"})
	if rec206.Code != http.StatusPartialContent || rec206.Body.String() != "23" {
		t.Fatalf("Range 206 = %d %q", rec206.Code, rec206.Body.String())
	}
	if rec206.Header().Get("Content-Range") != "bytes 1-2/4" {
		t.Errorf("206 Content-Range = %q", rec206.Header().Get("Content-Range"))
	}
	v = e.shareByID(sh.ID)
	if v.Hits != 1 || v.TransferredBytes != 10 {
		t.Fatalf("after 206: hits=%d bytes=%d, want 1/10", v.Hits, v.TransferredBytes)
	}

	// Byte budget: same window, same UA: a 4-byte request would need 14 > 12
	// -> refused (SV_SHR304 -> unified 404) and nothing is counted.
	rec := e.get(sh.Token, map[string]string{"User-Agent": "UA1", "Range": "bytes=0-1"})
	if rec.Code != http.StatusNotFound {
		// 2 bytes fit into the remaining 2-byte budget -> this succeeds.
		if rec.Code != http.StatusPartialContent {
			t.Fatalf("budget-fitting range = %d %s", rec.Code, rec.Body.String())
		}
	}
	v = e.shareByID(sh.ID)
	if v.TransferredBytes != 12 {
		t.Fatalf("budget fill bytes = %d, want 12", v.TransferredBytes)
	}
	// Budget exhausted: any further GET (even in a new window) is the unified 404.
	e.clock.Advance(31 * time.Second)
	rec = e.get(sh.Token, ua("UA1"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("budget exhausted GET = %d, want 404", rec.Code)
	}
	checkShareHeaders(t, "budget-404", rec.Header())
	// HEAD on the exhausted link is refused too (same 404 body).
	recHead := e.do(http.MethodHead, "/f/"+sh.Token, nil)
	if recHead.Code != http.StatusNotFound || !bytes.Equal(rec.Body.Bytes(), recHead.Body.Bytes()) {
		t.Fatalf("HEAD exhausted = %d %q", recHead.Code, recHead.Body.String())
	}

	// Hit limit: a fresh share with max_hits=1 and a different UA adds a new
	// hit; once max_hits is reached a new window is refused.
	f2 := e.write("/server/ten.txt", "0123456789")
	sh2 := e.share(f2.ID, 1, 3600)
	if rec := e.get(sh2.Token, ua("UA-A")); rec.Code != http.StatusOK {
		t.Fatalf("sh2 first = %d", rec.Code)
	}
	if v := e.shareByID(sh2.ID); v.Hits != 1 || v.TransferredBytes != 10 {
		t.Fatalf("sh2 counters = %d/%d", v.Hits, v.TransferredBytes)
	}
	e.clock.Advance(31 * time.Second)
	if rec := e.get(sh2.Token, ua("UA-A")); rec.Code != http.StatusNotFound {
		t.Fatalf("sh2 max_hits reached = %d, want 404", rec.Code)
	}
}

func TestShareDisabledSV_AUT204(t *testing.T) {
	e := newShareEnv(t)
	f := e.write("/server/a.txt", "hello")
	sh := e.share(f.ID, 3, 3600)
	e.putSettings(`{"share_enabled":false}`)

	rec := e.get(sh.Token, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("/f/ OFF status = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"code":"SV_AUT204"`) || !strings.Contains(body, `"layer":"disabled"`) {
		t.Fatalf("/f/ OFF body = %s, want SV_AUT204 layer disabled", body)
	}
	checkShareHeaders(t, "/f/ OFF", rec.Header())

	// Even an unknown token answers SV_AUT204 while the feature is off.
	rec = e.get("nope", nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"SV_AUT204"`) {
		t.Fatalf("unknown token while OFF = %d %s, want 403 SV_AUT204", rec.Code, rec.Body.String())
	}

	// Turning the feature back on restores delivery.
	e.putSettings(`{"share_enabled":true}`)
	rec = e.get(sh.Token, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("after re-enable = %d %q", rec.Code, rec.Body.String())
	}
}
