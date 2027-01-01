package consoleipc

import (
	"bytes"
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/errors"
)

// Socket defaults and limits fixed by the implementation plan (§PR-09).
const (
	// DefaultSocketPath is the local Console socket path.
	DefaultSocketPath = "/run/suzumemcp/console.sock"
	// SocketMode is the permission mode of the console socket.
	SocketMode os.FileMode = 0o600
	// DirMode is the permission mode of the socket directory.
	DirMode os.FileMode = 0o750

	// maxRequestBodyBytes bounds every local IPC request body (64 KiB).
	maxRequestBodyBytes int64 = 64 * 1024
	// maxSocketPathBytes is the longest accepted Unix socket path (Linux
	// sockaddr_un.sun_path is 108 bytes including the trailing NUL).
	maxSocketPathBytes = 107
	// maxClientIDBytes bounds a client_id taken from the URL path.
	maxClientIDBytes = 256
)

// Local management protocol routes (HTTP over the Unix domain socket).
const (
	PathAdminRecover     = "/v0/admin/recover"
	PathOAuthCodeApprove = "/v0/oauth/code/approve"
	PathOAuthCodeDeny    = "/v0/oauth/code/deny"
	PathOAuthDCRPending  = "/v0/oauth/dcr/pending"
	// dcrPathPrefix is joined with "<escaped client_id>/approve" or ".../deny".
	dcrPathPrefix = "/v0/oauth/dcr/"
)

// DCRApprovePath returns the approve route of clientID.
func DCRApprovePath(clientID string) string {
	return dcrPathPrefix + url.PathEscape(clientID) + "/approve"
}

// DCRDenyPath returns the deny route of clientID.
func DCRDenyPath(clientID string) string {
	return dcrPathPrefix + url.PathEscape(clientID) + "/deny"
}

// ErrPeerNotAllowed is returned when a socket peer's UID is not allowed.
// errors.Is(err, syscall.EPERM) is true.
var ErrPeerNotAllowed = fmt.Errorf("consoleipc: peer uid is not allowed: %w", syscall.EPERM)

// Options configures New / Listen.
type Options struct {
	// Path overrides the socket path (default DefaultSocketPath).
	Path string
	// Core is the shared use-case gateway (required).
	Core *core.App
	// Logger receives redacted operational logs; nil discards them.
	Logger *slog.Logger
	// AllowedUIDs overrides the set of permitted peer UIDs. nil means the
	// default policy: the current process EUID and root (uid 0). It exists so
	// tests can exercise the rejection path without another OS user.
	AllowedUIDs []uint32
	// PeerUID reads the peer UID of an accepted connection. nil uses
	// SO_PEERCRED on Linux; other platforms reject every connection.
	PeerUID func(net.Conn) (uint32, error)
	// ActorName maps a peer UID to the audit actor_id. nil uses the OS user
	// name for the UID, falling back to "uid:<uid>".
	ActorName func(uid uint32) string
}

// Server is the local Console Unix socket server.
type Server struct {
	core      *core.App
	log       *slog.Logger
	path      string
	allowed   map[uint32]struct{}
	peerUID   func(net.Conn) (uint32, error)
	actorName func(uid uint32) string

	mu      sync.Mutex
	ln      net.Listener
	httpSrv *http.Server
}

// New validates opts and returns a Server that is not listening yet.
func New(opts Options) (*Server, error) {
	if opts.Core == nil {
		return nil, fmt.Errorf("consoleipc: core app is required")
	}
	path := opts.Path
	if path == "" {
		path = DefaultSocketPath
	}
	if err := validateSocketPath(path); err != nil {
		return nil, err
	}
	uids := opts.AllowedUIDs
	if uids == nil {
		uids = defaultAllowedUIDs()
	}
	allowed := make(map[uint32]struct{}, len(uids))
	for _, uid := range uids {
		allowed[uid] = struct{}{}
	}
	peerUID := opts.PeerUID
	if peerUID == nil {
		peerUID = platformPeerUID
	}
	actorName := opts.ActorName
	if actorName == nil {
		actorName = defaultActorName
	}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{
		core:      opts.Core,
		log:       log,
		path:      path,
		allowed:   allowed,
		peerUID:   peerUID,
		actorName: actorName,
	}, nil
}

// Listen creates the socket directory and socket (mode 0600 in a 0750
// directory) and starts listening on the Unix domain socket.
func (s *Server) Listen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return fmt.Errorf("consoleipc: server is already listening")
	}
	if err := prepareSocketPath(s.path); err != nil {
		return err
	}
	ln, err := listenSocket(s.path)
	if err != nil {
		return err
	}
	s.ln = ln
	return nil
}

// Listen is New followed by Listen.
func Listen(opts Options) (*Server, error) {
	srv, err := New(opts)
	if err != nil {
		return nil, err
	}
	if err := srv.Listen(); err != nil {
		return nil, err
	}
	return srv, nil
}

// Path returns the socket path the server listens on.
func (s *Server) Path() string { return s.path }

type peerKey struct{}

type peerInfo struct {
	uid uint32
	err error
}

func (s *Server) uidAllowed(uid uint32) bool {
	_, ok := s.allowed[uid]
	return ok
}

// authorizePeer reads the peer UID of conn and applies the UID policy.
func (s *Server) authorizePeer(conn net.Conn) (uint32, error) {
	uid, err := s.peerUID(conn)
	if err != nil {
		return 0, fmt.Errorf("%w: peer credentials unavailable", ErrPeerNotAllowed)
	}
	if !s.uidAllowed(uid) {
		return uid, ErrPeerNotAllowed
	}
	return uid, nil
}

// Serve serves the console socket until ctx is canceled. It shuts the HTTP
// server down gracefully and removes the socket file before returning.
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	ln := s.ln
	if ln == nil {
		s.mu.Unlock()
		return fmt.Errorf("consoleipc: Listen must be called before Serve")
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(s.serveHTTP),
		ConnContext: func(cctx context.Context, c net.Conn) context.Context {
			uid, err := s.authorizePeer(c)
			return context.WithValue(cctx, peerKey{}, peerInfo{uid: uid, err: err})
		},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	s.httpSrv = srv
	s.mu.Unlock()

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		serr := <-errc
		s.cleanup()
		if serr != nil && !stderrors.Is(serr, http.ErrServerClosed) {
			return serr
		}
		return nil
	case serr := <-errc:
		s.cleanup()
		if stderrors.Is(serr, http.ErrServerClosed) {
			return nil
		}
		return serr
	}
}

// Close stops the server (if running) and removes its socket file.
func (s *Server) Close() error {
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.ln
	s.httpSrv = nil
	s.ln = nil
	s.mu.Unlock()
	var err error
	if srv != nil {
		err = srv.Close()
	} else if ln != nil {
		err = ln.Close()
	}
	removeSocketIfOurs(s.path)
	return err
}

// cleanup resets the listener state and removes the socket file.
func (s *Server) cleanup() {
	s.mu.Lock()
	s.httpSrv = nil
	s.ln = nil
	s.mu.Unlock()
	removeSocketIfOurs(s.path)
}

// serveHTTP gates every request on the peer UID recorded at accept time.
func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	info, ok := r.Context().Value(peerKey{}).(peerInfo)
	if !ok || info.err != nil || !s.uidAllowed(info.uid) {
		writePeerDenied(w)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	actorID := s.actorName(info.uid)

	switch r.URL.Path {
	case PathAdminRecover:
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleAdminRecover(w, r, actorID)
	case PathOAuthCodeApprove:
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleOAuthCodeDecision(w, r, actorID, true)
	case PathOAuthCodeDeny:
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleOAuthCodeDecision(w, r, actorID, false)
	case PathOAuthDCRPending:
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		s.handleDCRPending(w, r)
	default:
		clientID, action, ok := parseDCRPath(r.URL.EscapedPath())
		if !ok {
			writeError(w, errors.New("SV_REQ301"))
			return
		}
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		if action == "approve" {
			s.handleDCRApprove(w, r, actorID, clientID)
		} else {
			s.handleDCRDeny(w, r, actorID, clientID)
		}
	}
}

// ---------------------------------------------------------------- handlers

func (s *Server) handleAdminRecover(w http.ResponseWriter, r *http.Request, actorID string) {
	body, ok := readBody(w, r, false)
	if !ok {
		return
	}
	var req struct {
		PrincipalID string `json:"principal_id"`
	}
	if err := decodeJSON(body, &req); err != nil {
		writeError(w, errors.New("SV_REQ101").WithDetail("request body is not valid JSON"))
		return
	}
	res, e := s.core.AdminRecover(r.Context(), core.Actor{Type: "cli", ID: actorID}, req.PrincipalID)
	if e != nil {
		writeError(w, e)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleOAuthCodeDecision(w http.ResponseWriter, r *http.Request, actorID string, approve bool) {
	body, ok := readBody(w, r, false)
	if !ok {
		return
	}
	var req struct {
		RequestID               string `json:"request_id"`
		Code                    string `json:"code"`
		AcknowledgeRedirectHost bool   `json:"acknowledge_redirect_host"`
		Reason                  string `json:"reason"`
		PrincipalID             string `json:"principal_id"`
	}
	if err := decodeJSON(body, &req); err != nil {
		writeError(w, errors.New("SV_REQ101").WithDetail("request body is not valid JSON"))
		return
	}
	ctx := r.Context()
	// Resolve request_id or the 8-digit code; the code itself is never logged
	// or written to the audit detail.
	target, e := s.core.OAuth().ResolveDecisionTarget(ctx, req.RequestID, req.Code)
	if e != nil {
		writeError(w, e)
		return
	}
	actor := core.Actor{Type: "cli", ID: actorID, PrincipalID: strings.TrimSpace(req.PrincipalID)}
	res, e := s.core.DecideOAuthCode(ctx, actor, target.RequestID, approve, req.AcknowledgeRedirectHost, req.Reason)
	if e != nil {
		writeError(w, e)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDCRPending(w http.ResponseWriter, r *http.Request) {
	views, e := s.core.ListPendingDCR(r.Context())
	if e != nil {
		writeError(w, e)
		return
	}
	writeJSON(w, http.StatusOK, views)
}

func (s *Server) handleDCRApprove(w http.ResponseWriter, r *http.Request, actorID, clientID string) {
	body, ok := readBody(w, r, true)
	if !ok {
		return
	}
	if len(body) > 0 {
		var probe struct{}
		if err := decodeJSON(body, &probe); err != nil {
			writeError(w, errors.New("SV_REQ101").WithDetail("request body is not valid JSON"))
			return
		}
	}
	view, e := s.core.ApproveDCR(r.Context(), core.Actor{Type: "cli", ID: actorID}, clientID)
	if e != nil {
		writeError(w, e)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleDCRDeny(w http.ResponseWriter, r *http.Request, actorID, clientID string) {
	body, ok := readBody(w, r, true)
	if !ok {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if len(body) > 0 {
		if err := decodeJSON(body, &req); err != nil {
			writeError(w, errors.New("SV_REQ101").WithDetail("request body is not valid JSON"))
			return
		}
	}
	res, e := s.core.DenyDCR(r.Context(), core.Actor{Type: "cli", ID: actorID}, clientID, req.Reason)
	if e != nil {
		writeError(w, e)
		return
	}
	// res.ClientID is the canonical stored client_id, not the URL path fragment.
	writeJSON(w, http.StatusOK, res)
}

// ---------------------------------------------------------------- helpers

// defaultActorName resolves the OS user name for uid. It falls back to
// "uid:<uid>" when the user database has no entry (for example in a minimal
// container).
func defaultActorName(uid uint32) string {
	name, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil || name.Username == "" {
		return "uid:" + strconv.FormatUint(uint64(uid), 10)
	}
	return name.Username
}

// validateSocketPath rejects empty, relative, unclean, over-long or
// traversal socket paths. The socket path comes from configuration or
// --socket; it must be a normal absolute path to a file.
func validateSocketPath(path string) error {
	if path == "" {
		return fmt.Errorf("consoleipc: socket path must not be empty")
	}
	if strings.ContainsRune(path, 0) || strings.ContainsAny(path, "\r\n") {
		return fmt.Errorf("consoleipc: socket path must not contain control characters")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("consoleipc: socket path must be an absolute path")
	}
	if len(path) > maxSocketPathBytes {
		return fmt.Errorf("consoleipc: socket path is longer than %d bytes", maxSocketPathBytes)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("consoleipc: socket path must be clean (no '.', '..' or duplicate separators)")
	}
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == "." || part == ".." {
			return fmt.Errorf("consoleipc: socket path must not contain path traversal segments")
		}
	}
	dir, base := filepath.Split(path)
	if base == "" || base == "." || base == ".." || dir == "" {
		return fmt.Errorf("consoleipc: socket path must name a file")
	}
	if strings.ContainsAny(path, " \t") {
		return fmt.Errorf("consoleipc: socket path must not contain whitespace")
	}
	return nil
}

// parseDCRPath splits /v0/oauth/dcr/<escaped client_id>/{approve,deny}.
func parseDCRPath(escapedPath string) (clientID, action string, ok bool) {
	if !strings.HasPrefix(escapedPath, dcrPathPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(escapedPath, dcrPathPrefix)
	var tail string
	switch {
	case strings.HasSuffix(rest, "/approve"):
		action, tail = "approve", strings.TrimSuffix(rest, "/approve")
	case strings.HasSuffix(rest, "/deny"):
		action, tail = "deny", strings.TrimSuffix(rest, "/deny")
	default:
		return "", "", false
	}
	if tail == "" || strings.Contains(tail, "/") {
		return "", "", false
	}
	id, err := url.PathUnescape(tail)
	if err != nil || !validClientID(id) {
		return "", "", false
	}
	return id, action, true
}

// validClientID bounds and sanitises a client_id taken from the URL path.
func validClientID(id string) bool {
	if id == "" || len(id) > maxClientIDBytes {
		return false
	}
	if strings.Contains(id, "..") {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c < 0x20 || c == 0x7f || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

func requireMethod(w http.ResponseWriter, r *http.Request, allowed ...string) bool {
	for _, m := range allowed {
		if r.Method == m {
			return true
		}
		if m == http.MethodGet && r.Method == http.MethodHead {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	writeError(w, errors.New("SV_REQ302"))
	return false
}

// readBody reads at most maxRequestBodyBytes. With optional=true an empty
// body is accepted and returned as (nil, true).
func readBody(w http.ResponseWriter, r *http.Request, optional bool) ([]byte, bool) {
	if r.Body == nil {
		if optional {
			return nil, true
		}
		writeError(w, errors.New("SV_REQ101").WithDetail("request body is required"))
		return nil, false
	}
	limited := http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var mbe *http.MaxBytesError
		if stderrors.As(err, &mbe) {
			writeError(w, errors.New("SV_REQ501").WithDetail("request body is too large"))
			return nil, false
		}
		writeError(w, errors.New("SV_REQ101").WithDetail("request body could not be read"))
		return nil, false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		if optional {
			return nil, true
		}
		writeError(w, errors.New("SV_REQ101").WithDetail("request body is required"))
		return nil, false
	}
	if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
		mt := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
		if mt != "application/json" {
			writeError(w, errors.New("SV_REQ103").WithDetail("Content-Type must be application/json"))
			return nil, false
		}
	}
	return trimmed, true
}

// decodeJSON decodes exactly one JSON value and rejects trailing data.
func decodeJSON(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return stderrors.New("trailing data after JSON value")
	}
	return nil
}

// writeJSON writes v as JSON with Content-Type application/json.
func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		errors.WriteHTTP(w, errors.New("SV_SYS902"))
		return
	}
	if status < 100 || status > 599 {
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeError(w http.ResponseWriter, e *errors.Error) {
	if e == nil {
		e = errors.New("SV_SYS902")
	}
	errors.WriteHTTP(w, e)
}

// writePeerDenied answers a connection whose peer UID is not allowed. The
// body carries EPERM (the errno SO_PEERCRED authorization failure maps to).
func writePeerDenied(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"error":"EPERM","code":"EPERM","http_status":403,"detail":"peer uid is not allowed to use the console socket"}` + "\n"))
}

// SocketInspection is the result of InspectSocket (used by `suzumemcp doctor`).
type SocketInspection struct {
	Path       string
	Present    bool
	SocketMode os.FileMode
	OwnerUID   uint32
	Dir        string
	DirPresent bool
	DirMode    os.FileMode
	DirUID     uint32
	Issues     []string
}
