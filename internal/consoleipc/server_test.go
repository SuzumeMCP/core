//go:build !windows

// The console IPC suite exercises the Unix domain socket server: peer UID
// checks (SO_PEERCRED), socket/directory ownership and modes are Unix-only.
// On Windows the package only builds (fail-closed stubs), so the tests are
// excluded there as well; GOOS=windows go vet ./... still vets the package.

package consoleipc

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
	"github.com/SuzumeMCP/server/internal/store"
)

const (
	testAdminID  = "owner_01JQZ0000000000000000000A"
	testSecondID = "owner_01JQZ0000000000000000000B"
	testAgentID  = "ai_01JQZ00000000000000000001"
	fakeUID      = uint32(4242)
)

var testCodeKey = bytes.Repeat([]byte{0x33}, 32)

type ipcEnv struct {
	t         *testing.T
	ctx       context.Context
	clock     *platform.FakeClock
	cfg       *config.Config
	st        *store.Store
	kek       *crypto.KEK
	sockPath  string
	socketDir string
	srv       *Server
	client    *http.Client
	cancel    context.CancelFunc
	serveDone chan error
	stopped   bool
}

// shortTempDir returns a temporary directory with a short path: Linux limits a
// Unix socket path to 107 bytes and t.TempDir() embeds the (long) test name.
func shortTempDir(t *testing.T) string {
	t.Helper()
	if _, err := os.Stat("/tmp"); err == nil {
		if dir, err := os.MkdirTemp("/tmp", "smcp-"); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			return dir
		}
	}
	return t.TempDir()
}

func newIPCEnv(t *testing.T, mutate func(*Options)) *ipcEnv {
	t.Helper()
	dir := shortTempDir(t)
	sockDir := filepath.Join(dir, "run")
	sockPath := filepath.Join(sockDir, "console.sock")
	clock := platform.NewFakeClock(time.Unix(1767225600, 0))
	cfg := config.Default()
	cfg.PublicURL = "https://mcp.example.test"

	st, err := store.Open(filepath.Join(dir, "data"), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	now := clock.Now().Unix()
	if err := st.CreatePrincipal(ctx, store.Principal{
		ID: testAdminID, Kind: "owner", Name: "admin", Status: "active",
		IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal(admin): %v", err)
	}
	if err := st.CreatePrincipal(ctx, store.Principal{
		ID: testAgentID, Kind: "ai", Name: "agent", Status: "active",
		WakePolicy: "none", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal(agent): %v", err)
	}

	kek, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{
		Path:      filepath.Join(t.TempDir(), "master.key"),
		LookupEnv: func(string) (string, bool) { return "", false },
	})
	if err != nil {
		t.Fatalf("LoadOrCreateKEK: %v", err)
	}
	t.Cleanup(kek.Zero)

	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	consoleSvc, err := consoleauth.NewService(consoleauth.Options{
		Store: st, Config: cfg, Clock: clock, KEK: kek,
		IPHashSalt: bytes.Repeat([]byte{0x5a}, 32), Logger: discard,
	})
	if err != nil {
		t.Fatalf("consoleauth.NewService: %v", err)
	}
	oauthSvc, err := oauth.NewService(oauth.Options{
		Store: st, Config: cfg, Clock: clock,
		Secrets: oauth.Secrets{CodeHMAC: testCodeKey, DPoPNonceHMAC: bytes.Repeat([]byte{0x44}, 32)},
		Logger:  discard,
	})
	if err != nil {
		t.Fatalf("oauth.NewService: %v", err)
	}
	prSvc := principals.NewService(st, clock)
	app, err := core.New(core.Options{
		OAuth: oauthSvc, Principals: prSvc, ConsoleAuth: consoleSvc,
		Auditor: audit.NewRecorder(clock), Clock: clock, Logger: discard,
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	opts := Options{Path: sockPath, Core: app, Logger: discard}
	if mutate != nil {
		mutate(&opts)
	}
	srv, err := Listen(opts)
	if err != nil {
		t.Fatalf("consoleipc.Listen: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(runCtx) }()
	e := &ipcEnv{
		t: t, ctx: runCtx, clock: clock, cfg: cfg, st: st, kek: kek,
		sockPath: sockPath, socketDir: sockDir, srv: srv,
		cancel: cancel, serveDone: done,
	}
	e.client = &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 3 * time.Second}
				return d.DialContext(ctx, "unix", sockPath)
			},
		},
	}
	t.Cleanup(func() {
		if e.stopped {
			e.client.CloseIdleConnections()
			_ = srv.Close()
			return
		}
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("Serve did not stop after cancel")
		}
		e.client.CloseIdleConnections()
		_ = srv.Close()
	})
	return e
}

// stopServe cancels the server context and waits for Serve to return.
func (e *ipcEnv) stopServe() {
	e.t.Helper()
	if e.stopped {
		return
	}
	e.cancel()
	select {
	case err := <-e.serveDone:
		if err != nil {
			e.t.Fatalf("Serve: %v", err)
		}
		e.stopped = true
	case <-time.After(10 * time.Second):
		e.t.Fatal("Serve did not stop")
	}
}

func (e *ipcEnv) request(method, path, body string) (int, []byte) {
	e.t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(e.ctx, method, "http://console.sock"+path, rdr)
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		e.t.Fatalf("read response: %v", err)
	}
	return res.StatusCode, data
}

func (e *ipcEnv) requestJSON(method, path, body string) (int, map[string]any) {
	e.t.Helper()
	code, data := e.request(method, path, body)
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		e.t.Fatalf("%s %s: response is not a JSON object (%d): %s", method, path, code, data)
	}
	return code, m
}

func (e *ipcEnv) requestArray(method, path string) (int, []map[string]any) {
	e.t.Helper()
	code, data := e.request(method, path, "")
	var out []map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		e.t.Fatalf("%s %s: response is not a JSON array (%d): %s", method, path, code, data)
	}
	return code, out
}

func testCodeHMAC(code string) string {
	m := hmac.New(sha256.New, testCodeKey)
	m.Write([]byte(code))
	return hex.EncodeToString(m.Sum(nil))
}

func (e *ipcEnv) seedClient(c store.OAuthClient) store.OAuthClient {
	e.t.Helper()
	now := e.clock.Now().Unix()
	if c.ClientID == "" {
		c.ClientID = "cli_01JQZ0000000000000000001"
	}
	if c.ClientName == "" {
		c.ClientName = "Office App"
	}
	if len(c.RedirectURIs) == 0 {
		c.RedirectURIs = []string{"http://127.0.0.1:8787/callback"}
	}
	if len(c.RedirectHosts) == 0 {
		c.RedirectHosts = []string{"http://127.0.0.1:8787"}
	}
	if len(c.GrantTypes) == 0 {
		c.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	if len(c.ResponseTypes) == 0 {
		c.ResponseTypes = []string{"code"}
	}
	if c.TokenEndpointAuthMethod == "" {
		c.TokenEndpointAuthMethod = "none"
	}
	if c.RegistrationMethod == "" {
		c.RegistrationMethod = store.OAuthMethodPreRegistered
	}
	if c.RegistrationStatus == "" {
		c.RegistrationStatus = store.OAuthStatusApproved
	}
	if c.CreatedAt == 0 {
		c.CreatedAt = now
	}
	if err := e.st.CreateOAuthClient(e.ctx, c); err != nil {
		e.t.Fatalf("CreateOAuthClient(%s): %v", c.ClientID, err)
	}
	return c
}

func (e *ipcEnv) seedAuthRequest(requestID, code, clientID, redirectURI, redirectHost, resource, scope string, mutate func(*store.AuthorizeRequest)) store.AuthorizeRequest {
	e.t.Helper()
	now := e.clock.Now().Unix()
	req := store.AuthorizeRequest{
		RequestID: requestID, CodeHMAC: testCodeHMAC(code), ClientID: clientID,
		RedirectURI: redirectURI, RedirectHost: redirectHost, Resource: resource, Scope: scope,
		State: "st-1", CodeChallenge: strings.Repeat("A", 43), CodeChallengeMethod: "S256",
		Status: "issued", WaitCookieHash: "wait-" + requestID,
		CreatedAt: now, ExpiresAt: now + 600,
	}
	if mutate != nil {
		mutate(&req)
	}
	if err := e.st.CreateAuthorizeRequest(e.ctx, req); err != nil {
		e.t.Fatalf("CreateAuthorizeRequest(%s): %v", requestID, err)
	}
	return req
}

func (e *ipcEnv) auditLogs() []store.AuditLogRecord {
	e.t.Helper()
	rows, err := e.st.ListAuditLogs(context.Background(), 500)
	if err != nil {
		e.t.Fatalf("ListAuditLogs: %v", err)
	}
	return rows
}

func findAudit(rows []store.AuditLogRecord, action, targetID string) *store.AuditLogRecord {
	for i := range rows {
		if rows[i].Action == action && (targetID == "" || rows[i].TargetID == targetID) {
			return &rows[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------- socket

func TestSocketPermissionsOwnerAndDirectory(t *testing.T) {
	e := newIPCEnv(t, nil)
	euid := currentEUID()

	info, err := os.Lstat(e.sockPath)
	if err != nil {
		t.Fatalf("Lstat socket: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket path mode = %v, want a socket", info.Mode())
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("socket mode = %04o, want 0600", perm)
	}
	if uid, ok := fileOwnerUID(info); !ok || uid != euid {
		t.Errorf("socket owner uid = %d (ok=%v), want %d", uid, ok, euid)
	}

	dirInfo, err := os.Lstat(e.socketDir)
	if err != nil {
		t.Fatalf("Lstat dir: %v", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		t.Fatalf("socket directory is not a real directory: %v", dirInfo.Mode())
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o750 {
		t.Errorf("socket directory mode = %04o, want 0750", perm)
	}
	if uid, ok := fileOwnerUID(dirInfo); !ok || uid != euid {
		t.Errorf("socket directory owner uid = %d (ok=%v), want %d", uid, ok, euid)
	}

	// InspectSocket (used by doctor) accepts this socket.
	insp := InspectSocket(e.sockPath)
	if len(insp.Issues) != 0 {
		t.Fatalf("InspectSocket issues = %v, want none", insp.Issues)
	}
	if !insp.Present || insp.SocketMode != 0o600 || insp.DirMode != 0o750 || insp.OwnerUID != euid || insp.DirUID != euid {
		t.Fatalf("InspectSocket = %+v", insp)
	}
}

func TestSocketRecreatesStaleAndRefusesSymlinksOrForeignFiles(t *testing.T) {
	dir := filepath.Join(shortTempDir(t), "sockrun")

	// A stale socket owned by this user is replaced on startup.
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	stalePath := filepath.Join(dir, "stale.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: stalePath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix stale: %v", err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatalf("close stale: %v", err)
	}
	if _, err := os.Lstat(stalePath); err != nil {
		t.Fatalf("stale socket missing after close: %v", err)
	}

	// A symlink at the socket path is refused and its target is untouched.
	linkPath := filepath.Join(dir, "link.sock")
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := prepareSocketPath(linkPath); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("prepareSocketPath(symlink) = %v, want symbolic link refusal", err)
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "keep" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
	if info, err := os.Lstat(linkPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was removed or replaced: %v, %v", info, err)
	}

	// A regular file at the socket path is refused and left in place.
	filePath := filepath.Join(dir, "file.sock")
	if err := os.WriteFile(filePath, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := prepareSocketPath(filePath); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("prepareSocketPath(regular file) = %v, want not-a-socket refusal", err)
	}
	if _, err := os.Lstat(filePath); err != nil {
		t.Fatalf("regular file was removed: %v", err)
	}

	// A symlinked socket directory is refused.
	targetDir := filepath.Join(dir, "real")
	if err := os.Mkdir(targetDir, 0o750); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(dir, "dirlink")
	if err := os.Symlink(targetDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if err := prepareSocketPath(filepath.Join(dirLink, "console.sock")); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("prepareSocketPath(symlink dir) = %v, want symbolic link refusal", err)
	}

	// A fresh Listen over the stale socket succeeds and recreates it 0600.
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1767225600, 0))
	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	kek, _, err := crypto.LoadOrCreateKEK(crypto.KEKOptions{Path: filepath.Join(t.TempDir(), "k"), LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	defer kek.Zero()
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	consoleSvc, _ := consoleauth.NewService(consoleauth.Options{Store: st, Config: config.Default(), Clock: clock, KEK: kek, IPHashSalt: bytes.Repeat([]byte{1}, 32), Logger: discard})
	oauthSvc, _ := oauth.NewService(oauth.Options{Store: st, Config: config.Default(), Clock: clock, Secrets: oauth.Secrets{CodeHMAC: testCodeKey}, Logger: discard})
	app, err := core.New(core.Options{OAuth: oauthSvc, Principals: principals.NewService(st, clock), ConsoleAuth: consoleSvc, Clock: clock, Logger: discard})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Listen(Options{Path: stalePath, Core: app, Logger: discard})
	if err != nil {
		t.Fatalf("Listen over stale socket: %v", err)
	}
	defer srv.Close()
	info, err := os.Lstat(stalePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("recreated socket = %v, %v; want mode 0600", info, err)
	}
}

func TestValidateSocketPath(t *testing.T) {
	bad := []string{
		"", "relative/console.sock", "/run/suzumemcp/../console.sock", "/run//suzumemcp/console.sock",
		"/run/suzumemcp/./console.sock", "/", "/run/suzumemcp/", "/run/suzumemcp/console\x00.sock",
		"/run/suzu\nmcp/console.sock", "/run/suzumemcp/console sock",
		"/" + strings.Repeat("a", 120) + "/c.sock",
	}
	for _, p := range bad {
		if err := validateSocketPath(p); err == nil {
			t.Errorf("validateSocketPath(%q) = nil, want error", p)
		}
	}
	good := []string{"/run/suzumemcp/console.sock", "/tmp/x/console.sock"}
	for _, p := range good {
		if err := validateSocketPath(p); err != nil {
			t.Errorf("validateSocketPath(%q) = %v, want nil", p, err)
		}
	}
}

// ---------------------------------------------------------------- UID policy

func TestDefaultUIDPolicyAndEPERM(t *testing.T) {
	euid := currentEUID()
	if len(defaultAllowedUIDs()) != 2 || defaultAllowedUIDs()[0] != euid || defaultAllowedUIDs()[1] != 0 {
		t.Fatalf("defaultAllowedUIDs() = %v, want [euid=%d, 0]", defaultAllowedUIDs(), euid)
	}
	// Own UID and root are allowed; another UID is refused with EPERM.
	s := &Server{allowed: map[uint32]struct{}{euid: {}, 0: {}}}
	s.peerUID = func(net.Conn) (uint32, error) { return euid, nil }
	if uid, err := s.authorizePeer(nil); err != nil || uid != euid {
		t.Fatalf("authorizePeer(euid) = %d, %v; want allowed", uid, err)
	}
	s.peerUID = func(net.Conn) (uint32, error) { return 0, nil }
	if _, err := s.authorizePeer(nil); err != nil {
		t.Fatalf("authorizePeer(root) = %v, want allowed", err)
	}
	s.peerUID = func(net.Conn) (uint32, error) { return fakeUID, nil }
	_, err := s.authorizePeer(nil)
	if err == nil || !errors.Is(err, syscall.EPERM) {
		t.Fatalf("authorizePeer(other uid) = %v, want EPERM", err)
	}
	if !errors.Is(err, ErrPeerNotAllowed) {
		t.Fatalf("authorizePeer(other uid) does not wrap ErrPeerNotAllowed: %v", err)
	}
	// A failing peer-credential lookup fails closed with EPERM as well.
	s.peerUID = func(net.Conn) (uint32, error) { return 0, errors.New("no peer creds") }
	if _, err := s.authorizePeer(nil); err == nil || !errors.Is(err, syscall.EPERM) {
		t.Fatalf("authorizePeer(cred error) = %v, want EPERM", err)
	}
}

func TestOtherUIDConnectionRejectedWithEPERM(t *testing.T) {
	// The server-side UID reader reports a foreign UID (4242) while the default
	// policy allows only the service user and root: the connection must be
	// answered 403 with EPERM and never reach a handler.
	e := newIPCEnv(t, func(o *Options) {
		o.PeerUID = func(net.Conn) (uint32, error) { return fakeUID, nil }
	})
	code, data := e.request(http.MethodGet, PathOAuthDCRPending, "")
	if code != http.StatusForbidden {
		t.Fatalf("foreign uid GET pending = %d %s, want 403", code, data)
	}
	if !strings.Contains(string(data), `"EPERM"`) {
		t.Fatalf("foreign uid body = %s, want EPERM", data)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil || m["error"] != "EPERM" {
		t.Fatalf("foreign uid body = %s (%v)", data, err)
	}
}

func TestAllowedUIDOverridePermitsConfiguredPeer(t *testing.T) {
	// With an explicit AllowedUIDs list the same fake UID is accepted, proving
	// the policy is pluggable for tests and the handler is reachable.
	e := newIPCEnv(t, func(o *Options) {
		o.PeerUID = func(net.Conn) (uint32, error) { return fakeUID, nil }
		o.AllowedUIDs = []uint32{fakeUID}
	})
	code, list := e.requestArray(http.MethodGet, PathOAuthDCRPending)
	if code != http.StatusOK || len(list) != 0 {
		t.Fatalf("allowed override GET pending = %d %v, want 200 []", code, list)
	}
}

func TestRealSO_PEERCREDAllowsSameUser(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test")
	}
	// A normal environment uses the real SO_PEERCRED reader; the default
	// policy allows the current EUID, so every request in this suite proves
	// the same-user connection path works.
	e := newIPCEnv(t, nil)
	code, _ := e.request(http.MethodGet, PathOAuthDCRPending, "")
	if code != http.StatusOK {
		t.Fatalf("same-uid GET pending = %d, want 200", code)
	}
}

func TestNoTCPListener(t *testing.T) {
	e := newIPCEnv(t, nil)
	// The only listener is the Unix domain socket.
	e.srv.mu.Lock()
	ln := e.srv.ln
	e.srv.mu.Unlock()
	if ln == nil {
		t.Fatal("server has no listener")
	}
	if ln.Addr().Network() != "unix" {
		t.Fatalf("listener network = %q, want unix", ln.Addr().Network())
	}
	if _, ok := ln.(*net.UnixListener); !ok {
		t.Fatalf("listener type = %T, want *net.UnixListener", ln)
	}
	info, err := os.Lstat(e.sockPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket path is not a unix socket: %v, %v", info, err)
	}
	// No TCP port answers this management protocol: reserve a free TCP port,
	// close it, and confirm an HTTP request to it is refused.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("tcp probe unavailable: %v", err)
	}
	addr := probe.Addr().String()
	_ = probe.Close()
	c := &http.Client{Timeout: 500 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}}
	res, err := c.Get("http://" + addr + PathOAuthDCRPending)
	if err == nil {
		_ = res.Body.Close()
		t.Fatalf("TCP %s answered the management protocol (status %d); it must be UDS-only", addr, res.StatusCode)
	}
}

func TestShutdownRemovesSocket(t *testing.T) {
	e := newIPCEnv(t, nil)
	e.stopServe()
	if _, err := os.Lstat(e.sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket still present after shutdown: %v", err)
	}
}

// ---------------------------------------------------------------- admin recover

func TestAdminRecoverRevokesSessionsTokensAndAudits(t *testing.T) {
	e := newIPCEnv(t, nil)
	now := e.clock.Now().Unix()

	// Target principal (ai) with one family (AT + RT) and one Console session.
	if err := e.st.CreateTokenFamilyWithTokens(e.ctx, store.TokenFamily{
		FamilyID: "tf_target", PrincipalID: testAgentID, ClientID: "cli_x", Audience: "mcp",
		CreatedAt: now, AbsoluteExpiresAt: now + 3600,
	}, []store.Token{
		{ID: "tok_at_target", TokenHash: "hash_at_target", TokenType: "access", FamilyID: "tf_target", PrincipalID: testAgentID, Audience: "mcp", IssuedAt: now, ExpiresAt: now + 600},
		{ID: "tok_rt_target", TokenHash: "hash_rt_target", TokenType: "refresh", FamilyID: "tf_target", PrincipalID: testAgentID, Audience: "mcp", IssuedAt: now, ExpiresAt: now + 3600},
	}); err != nil {
		t.Fatalf("seed target tokens: %v", err)
	}
	if err := e.st.CreateConsoleSession(e.ctx, store.ConsoleSession{
		ID: "cs_target", SessionHash: "sh_target", AdminPrincipalID: testAgentID, AuthMethod: "cookie_totp",
		CSRFTokenHash: "csrf", UAHash: "ua", InitialIPHash: "ip",
		CreatedAt: now, LastSeenAt: now, IdleExpiresAt: now + 3600, MaxExpiresAt: now + 86400,
	}); err != nil {
		t.Fatalf("seed target session: %v", err)
	}
	// An unrelated principal must stay untouched.
	if err := e.st.CreateTokenFamilyWithTokens(e.ctx, store.TokenFamily{
		FamilyID: "tf_other", PrincipalID: testAdminID, ClientID: "cli_x", Audience: "mcp",
		CreatedAt: now, AbsoluteExpiresAt: now + 3600,
	}, []store.Token{
		{ID: "tok_other", TokenHash: "hash_other", TokenType: "access", FamilyID: "tf_other", PrincipalID: testAdminID, Audience: "mcp", IssuedAt: now, ExpiresAt: now + 600},
	}); err != nil {
		t.Fatalf("seed other token: %v", err)
	}

	code, body := e.requestJSON(http.MethodPost, PathAdminRecover, `{"principal_id":"`+testAgentID+`"}`)
	if code != http.StatusOK {
		t.Fatalf("admin recover = %d %v", code, body)
	}
	if body["principal_id"] != testAgentID || body["action"] != "recovery_via_cli" {
		t.Fatalf("admin recover body = %v", body)
	}
	if got := body["tokens_revoked"].(float64); got != 2 {
		t.Errorf("tokens_revoked = %v, want 2", got)
	}
	if got := body["sessions_revoked"].(float64); got != 1 {
		t.Errorf("sessions_revoked = %v, want 1", got)
	}

	// Every session and token of the target is revoked.
	sessions, err := e.st.ListConsoleSessions(e.ctx, testAgentID)
	if err != nil || len(sessions) != 1 || sessions[0].RevokedAt == nil {
		t.Fatalf("target sessions after recover = %+v, %v; want revoked", sessions, err)
	}
	for _, tid := range []string{"tok_at_target", "tok_rt_target"} {
		tok, err := e.st.GetToken(e.ctx, tid)
		if err != nil || tok.RevokedAt == 0 {
			t.Errorf("token %s after recover = %+v, %v; want revoked", tid, tok, err)
		}
	}
	fam, err := e.st.GetTokenFamily(e.ctx, "tf_target")
	if err != nil || fam.RevokedAt == 0 {
		t.Errorf("token family tf_target after recover = %+v, %v; want revoked", fam, err)
	}
	other, err := e.st.GetToken(e.ctx, "tok_other")
	if err != nil || other.RevokedAt != 0 {
		t.Errorf("unrelated token was revoked: %+v, %v", other, err)
	}

	// Audit: actor_type cli, action recovery_via_cli, target = principal.
	logs := e.auditLogs()
	rec := findAudit(logs, "recovery_via_cli", testAgentID)
	if rec == nil {
		t.Fatalf("audit recovery_via_cli missing: %+v", logs)
	}
	if rec.ActorType != "cli" {
		t.Errorf("audit actor_type = %q, want cli", rec.ActorType)
	}
	if rec.ActorID == "" {
		t.Errorf("audit actor_id is empty")
	}
	if rec.TargetType != "principal" || rec.Outcome != "success" {
		t.Errorf("audit row = %+v", rec)
	}
	if !strings.Contains(rec.DetailJSON, `"tokens_revoked":2`) || !strings.Contains(rec.DetailJSON, `"sessions_revoked":1`) {
		t.Errorf("audit detail = %s", rec.DetailJSON)
	}

	// Missing parameter and unknown principal.
	code, body = e.requestJSON(http.MethodPost, PathAdminRecover, `{}`)
	if code != http.StatusBadRequest || body["code"] != "SV_REQ102" {
		t.Errorf("recover without principal_id = %d %v, want 400 SV_REQ102", code, body)
	}
	code, body = e.requestJSON(http.MethodPost, PathAdminRecover, `{"principal_id":"owner_does_not_exist"}`)
	if code != http.StatusNotFound || body["code"] != "CO_RES301" {
		t.Errorf("recover unknown principal = %d %v, want 404 CO_RES301", code, body)
	}
}

// ---------------------------------------------------------------- OAuth code

func TestOAuthCodeApproveDenyMatchesConsoleAPIStateAndAudit(t *testing.T) {
	e := newIPCEnv(t, nil)
	e.seedClient(store.OAuthClient{ClientID: "cli_app", ClientName: "Office App"})
	e.seedAuthRequest("oar_cli_approve", "12345678", "cli_app",
		"http://127.0.0.1:8787/cb", "http://127.0.0.1:8787", "mcp", "file_read", nil)
	e.seedAuthRequest("oar_cli_deny", "87654321", "cli_app",
		"http://127.0.0.1:8787/cb", "http://127.0.0.1:8787", "mcp", "file_read", nil)
	e.seedAuthRequest("oar_cli_expired", "11110000", "cli_app",
		"http://127.0.0.1:8787/cb", "http://127.0.0.1:8787", "mcp", "file_read",
		func(r *store.AuthorizeRequest) { r.ExpiresAt = e.clock.Now().Unix() - 1 })

	// Approve: 200 with the same DecideResult shape as the Console API.
	code, body := e.requestJSON(http.MethodPost, PathOAuthCodeApprove, `{"request_id":"oar_cli_approve","reason":"cli ok"}`)
	if code != http.StatusOK {
		t.Fatalf("code approve = %d %v", code, body)
	}
	if body["decision"] != "approved" || body["request_id"] != "oar_cli_approve" || body["client_id"] != "cli_app" {
		t.Fatalf("approve body = %v", body)
	}
	req, err := e.st.GetAuthorizeRequest(e.ctx, "oar_cli_approve")
	if err != nil || req.Status != "approved" || req.DecidedAt == 0 {
		t.Fatalf("stored request after approve = %+v, %v", req, err)
	}
	// The single active Console administrator is chosen as decided_by.
	if req.DecidedBy != testAdminID {
		t.Errorf("decided_by = %q, want %q (the single active console admin)", req.DecidedBy, testAdminID)
	}

	// Already decided -> 409 SV_APR401 (same as the Console API).
	code, body = e.requestJSON(http.MethodPost, PathOAuthCodeApprove, `{"request_id":"oar_cli_approve"}`)
	if code != http.StatusConflict || body["code"] != "SV_APR401" {
		t.Errorf("approve twice = %d %v, want 409 SV_APR401", code, body)
	}

	// Deny by 8-digit code (alternative to request_id).
	code, body = e.requestJSON(http.MethodPost, PathOAuthCodeDeny, `{"code":"87654321","reason":"not now"}`)
	if code != http.StatusOK || body["decision"] != "denied" {
		t.Fatalf("code deny = %d %v", code, body)
	}
	req, _ = e.st.GetAuthorizeRequest(e.ctx, "oar_cli_deny")
	if req.Status != "denied" || req.DecidedAt == 0 {
		t.Errorf("stored request after deny = %+v, want denied", req)
	}

	// Expired -> 410 SV_OAU302.
	code, body = e.requestJSON(http.MethodPost, PathOAuthCodeApprove, `{"request_id":"oar_cli_expired"}`)
	if code != http.StatusGone || body["code"] != "SV_OAU302" {
		t.Errorf("approve expired = %d %v, want 410 SV_OAU302", code, body)
	}
	// Unknown request -> 404 SV_OAU301.
	code, body = e.requestJSON(http.MethodPost, PathOAuthCodeApprove, `{"request_id":"oar_missing"}`)
	if code != http.StatusNotFound || body["code"] != "SV_OAU301" {
		t.Errorf("approve unknown = %d %v, want 404 SV_OAU301", code, body)
	}

	// Audit: same action names as the Console API, actor_type cli, no plaintext code.
	logs := e.auditLogs()
	ap := findAudit(logs, "oauth.code.approved", "oar_cli_approve")
	if ap == nil || ap.ActorType != "cli" || ap.Outcome != "success" || ap.ActorID == "" {
		t.Fatalf("audit oauth.code.approved = %+v (logs %d)", ap, len(logs))
	}
	de := findAudit(logs, "oauth.code.denied", "oar_cli_deny")
	if de == nil || de.ActorType != "cli" || de.Outcome != "success" {
		t.Fatalf("audit oauth.code.denied = %+v", de)
	}
	if !strings.Contains(ap.DetailJSON, `"phishing_level":"none"`) || !strings.Contains(ap.DetailJSON, `"acknowledge_redirect_host":false`) {
		t.Errorf("audit detail = %s", ap.DetailJSON)
	}
	for _, r := range logs {
		blob := r.Action + "|" + r.TargetID + "|" + r.ActorID + "|" + r.DetailJSON
		for _, plain := range []string{"12345678", "87654321", "11110000"} {
			if strings.Contains(blob, plain) {
				t.Fatalf("audit row leaks plaintext approval code %s: %+v", plain, r)
			}
		}
	}
}

func TestOAuthCodeDangerRequiresAcknowledgeAndPrincipalSelection(t *testing.T) {
	e := newIPCEnv(t, nil)
	e.seedClient(store.OAuthClient{
		ClientID: "cli_danger", ClientName: "Evil App",
		RedirectURIs: []string{"https://evil.example/cb"}, RedirectHosts: []string{"https://evil.example"},
		Scope: "file_write", RegistrationMethod: store.OAuthMethodDCR,
	})
	e.seedAuthRequest("oar_danger", "22223333", "cli_danger",
		"https://evil.example/cb", "https://evil.example", "mcp", "file_write", nil)

	// Danger warning without acknowledge_redirect_host -> 400 SV_REQ102.
	code, body := e.requestJSON(http.MethodPost, PathOAuthCodeApprove, `{"request_id":"oar_danger"}`)
	if code != http.StatusBadRequest || body["code"] != "SV_REQ102" {
		t.Fatalf("danger approve without ack = %d %v, want 400 SV_REQ102", code, body)
	}
	// With acknowledgement the approval succeeds.
	code, body = e.requestJSON(http.MethodPost, PathOAuthCodeApprove, `{"request_id":"oar_danger","acknowledge_redirect_host":true}`)
	if code != http.StatusOK || body["decision"] != "approved" {
		t.Fatalf("danger approve with ack = %d %v", code, body)
	}
	pw, _ := body["phishing_warning"].(map[string]any)
	if pw["level"] != "danger" {
		t.Errorf("phishing_warning = %v, want danger", pw)
	}

	// Add a second active console admin: the CLI approval needs principal_id.
	now := e.clock.Now().Unix()
	if err := e.st.CreatePrincipal(e.ctx, store.Principal{
		ID: testSecondID, Kind: "owner", Name: "admin2", Status: "active",
		IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreatePrincipal(second): %v", err)
	}
	e.seedAuthRequest("oar_two_admins", "44445555", "cli_danger", "https://evil.example/cb", "https://evil.example", "mcp", "file_read", nil)
	code, body = e.requestJSON(http.MethodPost, PathOAuthCodeApprove, `{"request_id":"oar_two_admins","acknowledge_redirect_host":true}`)
	if code != http.StatusBadRequest || body["code"] != "SV_REQ102" || !strings.Contains(body["detail"].(string), "principal_id") {
		t.Fatalf("two admins without principal_id = %d %v, want 400 SV_REQ102 mentioning principal_id", code, body)
	}
	code, body = e.requestJSON(http.MethodPost, PathOAuthCodeApprove, `{"request_id":"oar_two_admins","acknowledge_redirect_host":true,"principal_id":"`+testSecondID+`"}`)
	if code != http.StatusOK {
		t.Fatalf("two admins with principal_id = %d %v", code, body)
	}
	req, _ := e.st.GetAuthorizeRequest(e.ctx, "oar_two_admins")
	if req.DecidedBy != testSecondID {
		t.Errorf("decided_by = %q, want explicit %q", req.DecidedBy, testSecondID)
	}
}

// ---------------------------------------------------------------- DCR

func TestDCRPendingApproveDenyMatchesConsoleAPIStateAndAudit(t *testing.T) {
	e := newIPCEnv(t, nil)
	now := e.clock.Now().Unix()
	e.seedClient(store.OAuthClient{
		ClientID: "cli_dcr_p1", ClientName: "Pending One",
		RedirectURIs: []string{"https://p1.example/cb"}, RedirectHosts: []string{"https://p1.example"},
		Scope: "file_read", RegistrationMethod: store.OAuthMethodDCR,
		RegistrationStatus: store.OAuthStatusPendingApproval,
		MetadataJSON:       `{"client_name":"Pending One"}`,
		ExpiresAt:          now + 86400,
	})
	e.seedClient(store.OAuthClient{
		ClientID: "cli_dcr_p2", ClientName: "Pending Two",
		RedirectURIs: []string{"http://127.0.0.1:9000/cb"}, RedirectHosts: []string{"http://127.0.0.1:9000"},
		Scope: "file_read", RegistrationMethod: store.OAuthMethodDCR,
		RegistrationStatus: store.OAuthStatusPendingApproval,
		ExpiresAt:          now + 86400,
	})

	code, list := e.requestArray(http.MethodGet, PathOAuthDCRPending)
	if code != http.StatusOK || len(list) != 2 {
		t.Fatalf("pending = %d, %d items; want 200 2 items", code, len(list))
	}
	for _, k := range []string{"client_id", "client_name", "redirect_uris", "redirect_hosts", "grant_types",
		"scope", "token_endpoint_auth_method", "registration_method", "created_at", "expires_at",
		"remaining_sec", "phishing_warning"} {
		if _, ok := list[0][k]; !ok {
			t.Errorf("pending item missing %q: %v", k, list[0])
		}
	}

	// Approve p1.
	code, body := e.requestJSON(http.MethodPost, DCRApprovePath("cli_dcr_p1"), "{}")
	if code != http.StatusOK || body["registration_status"] != "approved" || body["client_id"] != "cli_dcr_p1" {
		t.Fatalf("dcr approve = %d %v", code, body)
	}
	if by, _ := body["approved_by"].(string); by == "" {
		t.Errorf("approved_by is empty: %v", body)
	}
	// Already approved -> 409 SV_APR401 with detail.state=approved.
	code, body = e.requestJSON(http.MethodPost, DCRApprovePath("cli_dcr_p1"), "")
	if code != http.StatusConflict || body["code"] != "SV_APR401" || !strings.Contains(body["detail"].(string), `"state":"approved"`) {
		t.Errorf("dcr approve twice = %d %v, want 409 SV_APR401 detail.state=approved", code, body)
	}
	// Denying an approved client -> 409 SV_APR401.
	code, body = e.requestJSON(http.MethodPost, DCRDenyPath("cli_dcr_p1"), `{}`)
	if code != http.StatusConflict || body["code"] != "SV_APR401" {
		t.Errorf("dcr deny approved = %d %v, want 409 SV_APR401", code, body)
	}

	// Deny p2 -> deleted immediately, client_id unusable.
	code, body = e.requestJSON(http.MethodPost, DCRDenyPath("cli_dcr_p2"), `{"reason":"unknown app"}`)
	if code != http.StatusOK || body["status"] != "denied" || body["deleted"] != true || body["client_id"] != "cli_dcr_p2" {
		t.Fatalf("dcr deny = %d %v", code, body)
	}
	if _, err := e.st.GetOAuthClient(e.ctx, "cli_dcr_p2"); err == nil || !store.IsKind(err, store.KindNotFound) {
		t.Fatalf("denied client still present: %v", err)
	}
	code, body = e.requestJSON(http.MethodPost, DCRDenyPath("cli_dcr_p2"), "")
	if code != http.StatusNotFound || body["code"] != "SV_REQ301" {
		t.Errorf("dcr deny again = %d %v, want 404 SV_REQ301", code, body)
	}
	// Unknown client -> 404 SV_REQ301.
	code, body = e.requestJSON(http.MethodPost, DCRApprovePath("cli_missing"), "")
	if code != http.StatusNotFound || body["code"] != "SV_REQ301" {
		t.Errorf("dcr approve missing = %d %v, want 404 SV_REQ301", code, body)
	}

	// Pending list is now empty.
	code, list = e.requestArray(http.MethodGet, PathOAuthDCRPending)
	if code != http.StatusOK || len(list) != 0 {
		t.Errorf("pending after decisions = %d, %d items; want 200 []", code, len(list))
	}

	// Audit rows use the Console API action names with actor_type cli.
	logs := e.auditLogs()
	ap := findAudit(logs, "oauth.dcr.approved", "cli_dcr_p1")
	if ap == nil || ap.ActorType != "cli" || ap.Outcome != "success" || ap.ActorID == "" {
		t.Fatalf("audit oauth.dcr.approved = %+v", ap)
	}
	de := findAudit(logs, "oauth.dcr.denied", "cli_dcr_p2")
	if de == nil || de.ActorType != "cli" || de.Outcome != "success" {
		t.Fatalf("audit oauth.dcr.denied = %+v", de)
	}
	if !strings.Contains(de.DetailJSON, `"deleted":true`) {
		t.Errorf("audit deny detail = %s", de.DetailJSON)
	}
}

// ---------------------------------------------------------------- protocol

func TestProtocolErrorsAndRouting(t *testing.T) {
	e := newIPCEnv(t, nil)

	// Unknown path -> 404 SV_REQ301.
	code, body := e.requestJSON(http.MethodGet, "/v0/unknown", "")
	if code != http.StatusNotFound || body["code"] != "SV_REQ301" {
		t.Errorf("unknown path = %d %v, want 404 SV_REQ301", code, body)
	}
	// Wrong method -> 405 SV_REQ302 with Allow.
	code, data := e.request(http.MethodGet, PathAdminRecover, "")
	if code != http.StatusMethodNotAllowed || !strings.Contains(string(data), "SV_REQ302") {
		t.Errorf("GET admin recover = %d %s, want 405 SV_REQ302", code, data)
	}
	// Invalid JSON -> 400 SV_REQ101.
	code, body = e.requestJSON(http.MethodPost, PathAdminRecover, `{"principal_id":`)
	if code != http.StatusBadRequest || body["code"] != "SV_REQ101" {
		t.Errorf("invalid JSON = %d %v, want 400 SV_REQ101", code, body)
	}
	// Wrong Content-Type -> 400 SV_REQ103.
	req, _ := http.NewRequestWithContext(e.ctx, http.MethodPost, "http://console.sock"+PathAdminRecover, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "text/plain")
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("text/plain request: %v", err)
	}
	txt, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnsupportedMediaType || !strings.Contains(string(txt), "SV_REQ103") {
		t.Errorf("text/plain = %d %s, want 415 SV_REQ103", res.StatusCode, txt)
	}
	// Path traversal / malformed client_id in DCR paths never reaches a handler.
	for _, p := range []string{
		"/v0/oauth/dcr/../approve", "/v0/oauth/dcr/a%2Fb/approve",
		"/v0/oauth/dcr//approve", "/v0/oauth/dcr/x..y/deny", "/v0/oauth/dcr/foo/approve/extra",
	} {
		code, body := e.requestJSON(http.MethodPost, p, "")
		if code != http.StatusNotFound || body["code"] != "SV_REQ301" {
			t.Errorf("POST %s = %d %v, want 404 SV_REQ301", p, code, body)
		}
	}
}

func TestParseDCRPath(t *testing.T) {
	if id, action, ok := parseDCRPath("/v0/oauth/dcr/cli_abc/approve"); !ok || id != "cli_abc" || action != "approve" {
		t.Errorf("parse approve = %q %q %v", id, action, ok)
	}
	if id, action, ok := parseDCRPath("/v0/oauth/dcr/cli%5Fabc/deny"); !ok || id != "cli_abc" || action != "deny" {
		t.Errorf("parse deny escaped = %q %q %v", id, action, ok)
	}
	for _, p := range []string{
		"/v0/oauth/dcr//approve", "/v0/oauth/dcr/a/b/approve", "/v0/oauth/dcr/../approve",
		"/v0/oauth/dcr/a%2Fb/approve", "/v0/oauth/dcr/abc", "/v0/oauth/x/abc/approve",
	} {
		if _, _, ok := parseDCRPath(p); ok {
			t.Errorf("parseDCRPath(%q) accepted, want rejected", p)
		}
	}
}
