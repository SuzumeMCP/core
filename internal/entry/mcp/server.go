// Package mcpentry is the L4 entry package for the MCP Profile at /mcp:
// POST/GET/DELETE, protocol version negotiation (2026-07-28 primary plus the
// three legacy versions), JSON-RPC error mapping, the tool registry and the
// ai_* option (PR-16).
//
// Allowed internal imports: L0, core, httpapi. Every tool execution is a core
// use case (core.MCPCallTool -> jobs.Enqueue / authz.Evaluate); this package
// owns only the JSON-RPC protocol layer.
package mcpentry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	stderrors "errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/platform"
)

// PathMCP is the MCP Profile endpoint (POST/GET/DELETE /mcp).
const PathMCP = "/mcp"

const (
	// maxMCPBodyBytes bounds one POST /mcp JSON-RPC body after authentication.
	maxMCPBodyBytes int64 = 1 << 20
	// maxInlineResultBytes: a tools/call result larger than this is stored in
	// the CAS and returned as a $suzume_ref envelope.
	maxInlineResultBytes = 64 << 10
	// legacySessionTTL is the idle lifetime of a Legacy stateful session.
	legacySessionTTL = 24 * time.Hour
	// defaultStreamHeartbeat is the SSE comment interval on GET /mcp.
	defaultStreamHeartbeat = 15 * time.Second
	// serverVersion is the serverInfo.version advertised by initialize.
	serverVersion = "0.1.0"
	// DefaultToolTimeout is the fallback tools/call deadline used when neither
	// Options.ToolTimeout nor Config.MCP.ToolTimeoutSec is set (90s, above the
	// 60s long-poll maximum).
	DefaultToolTimeout = time.Duration(config.DefaultMCPToolTimeoutSec) * time.Second
)

// Options configures Register.
type Options struct {
	Config *config.Config
	Clock  platform.Clock
	Logger *slog.Logger
	// Core is the shared use-case gateway (auth + MCP tool execution).
	Core *core.App
	// StreamHeartbeat overrides the GET /mcp SSE heartbeat interval (tests).
	StreamHeartbeat time.Duration
	// ToolTimeout overrides the tools/call deadline (tests). Zero uses
	// Config.MCP.ToolTimeoutSec; a zero config value falls back to 90s.
	ToolTimeout time.Duration
	// callTool overrides Core.MCPCallTool (tests: deterministic slow tool
	// handler for the deadline path). Nil uses Core.MCPCallTool.
	callTool func(ctx context.Context, principalID, tool string, args map[string]any) (any, *errors.Error)
}

type mcpSession struct {
	ID                 string
	PrincipalID        string
	ProtocolVersion    string
	ClientCapabilities map[string]any
	CreatedAt          time.Time
	ExpiresAt          time.Time
}

type handler struct {
	cfg         *config.Config
	core        *core.App
	clock       platform.Clock
	logger      *slog.Logger
	heartbeat   time.Duration
	toolTimeout time.Duration
	callTool    func(ctx context.Context, principalID, tool string, args map[string]any) (any, *errors.Error)

	mu       sync.Mutex
	sessions map[string]*mcpSession
}

// Register adds the MCP Profile routes to r:
//
//	POST   /mcp   JSON-RPC 2.0 over HTTP (2026-07-28 stateless, Legacy stateful)
//	GET    /mcp   SSE stream
//	DELETE /mcp   Legacy session termination (2025-11-25 and earlier)
func Register(r *httpapi.Router, opts Options) error {
	if r == nil {
		return errors.NewInvalidConfig("mcpentry: nil router")
	}
	if opts.Core == nil {
		return errors.NewInvalidConfig("mcpentry: core app is required")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	hb := opts.StreamHeartbeat
	if hb <= 0 {
		hb = defaultStreamHeartbeat
	}
	callTool := opts.callTool
	if callTool == nil {
		callTool = opts.Core.MCPCallTool
	}
	h := &handler{
		cfg: cfg, core: opts.Core, clock: clock, logger: opts.Logger,
		heartbeat: hb, toolTimeout: resolveToolTimeout(opts, cfg), callTool: callTool,
		sessions: map[string]*mcpSession{},
	}
	r.HandleFunc(http.MethodPost, PathMCP, h.handlePost)
	r.HandleFunc(http.MethodGet, PathMCP, h.handleGet)
	r.HandleFunc(http.MethodDelete, PathMCP, h.handleDelete)
	return nil
}

// resolveToolTimeout picks the MCP tools/call deadline: an injected
// Options.ToolTimeout (tests) wins, then Config.MCP.ToolTimeoutSec, then the
// documented default of 90 seconds.
func resolveToolTimeout(opts Options, cfg *config.Config) time.Duration {
	if opts.ToolTimeout > 0 {
		return opts.ToolTimeout
	}
	if cfg != nil && cfg.MCP.ToolTimeoutSec > 0 {
		return time.Duration(cfg.MCP.ToolTimeoutSec) * time.Second
	}
	return DefaultToolTimeout
}

func requestURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + r.URL.RequestURI()
}

// authenticate verifies the MCP Profile bearer credential (OAuth access token
// or static bearer with aud=mcp). Transport-layer failures are HTTP status +
// WWW-Authenticate (resource_metadata always present) + JSON error, never a
// JSON-RPC error object.
func (h *handler) authenticate(w http.ResponseWriter, r *http.Request) (core.MCPIdentity, bool) {
	bearer := extractBearer(r.Header.Get("Authorization"))
	if bearer == "" {
		if ch, err := errors.WWWAuthenticateMissingToken(r.Host, errors.ProfileMCP); err == nil {
			w.Header().Set("WWW-Authenticate", ch)
		}
		errors.WriteHTTP(w, errors.New("SV_OAU201").WithDetail("access token is missing"))
		return core.MCPIdentity{}, false
	}
	ident, e := h.core.AuthenticateMCP(r.Context(), bearer, r.Header.Get("DPoP"), r.Method, requestURL(r))
	if e != nil {
		switch e.Code {
		case "SV_OAU201", "SV_OAU202", "SV_OAU203", "SV_OAU204", "SV_OAU205", "SV_OAU206", "SV_OAU208",
			"SV_AUT202", "SV_AUT203", "SV_AUT204":
			if ch, err := errors.WWWAuthenticateInvalidToken(r.Host, errors.ProfileMCP); err == nil {
				w.Header().Set("WWW-Authenticate", ch)
			}
		case "SV_AUT201":
			scope := strings.TrimSpace(ident.Scope)
			if scope == "" {
				scope = "mcp"
			}
			if ch, err := errors.WWWAuthenticateInsufficientScope(r.Host, errors.ProfileMCP, scope); err == nil {
				w.Header().Set("WWW-Authenticate", ch)
			}
		}
		errors.WriteHTTP(w, e)
		return core.MCPIdentity{}, false
	}
	return ident, true
}

// ---------------------------------------------------------------- POST /mcp

func (h *handler) handlePost(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMCPBodyBytes))
	if err != nil {
		if httpapi.IsBodyTooLarge(err) {
			errors.WriteHTTP(w, errors.New("SV_REQ501").WithDetail("request body is too large"))
			return
		}
		errors.WriteHTTP(w, errors.New("SV_REQ101").WithDetail("request body could not be read"))
		return
	}
	if !json.Valid(body) {
		writeRPCError(w, http.StatusBadRequest, nil, plainRPCError(errors.JSONRPCParseError, "ParseError"))
		return
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
		writeRPCError(w, http.StatusBadRequest, nil, plainRPCError(errors.JSONRPCInvalidRequest, "InvalidRequest"))
		return
	}
	// id: string, number or null; absent means notification.
	idRaw, hasID := raw["id"]
	if hasID && !validRPCID(idRaw) {
		writeRPCError(w, http.StatusBadRequest, nil, plainRPCError(errors.JSONRPCInvalidRequest, "InvalidRequest"))
		return
	}
	var jsonrpc, method string
	if v, ok := raw["jsonrpc"]; !ok || json.Unmarshal(v, &jsonrpc) != nil || jsonrpc != "2.0" {
		writeRPCError(w, http.StatusBadRequest, idRaw, plainRPCError(errors.JSONRPCInvalidRequest, "InvalidRequest"))
		return
	}
	if v, ok := raw["method"]; !ok || json.Unmarshal(v, &method) != nil || strings.TrimSpace(method) == "" {
		writeRPCError(w, http.StatusBadRequest, idRaw, plainRPCError(errors.JSONRPCInvalidRequest, "InvalidRequest"))
		return
	}
	paramsObj := map[string]any{}
	if p, ok := raw["params"]; ok && len(p) > 0 && string(p) != "null" {
		var m map[string]any
		if err := json.Unmarshal(p, &m); err != nil || m == nil {
			writeRPCError(w, http.StatusBadRequest, idRaw, plainRPCError(errors.JSONRPCInvalidRequest, "InvalidRequest"))
			return
		}
		paramsObj = m
	}
	if !hasID {
		if strings.HasPrefix(method, "notifications/") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeRPCError(w, http.StatusBadRequest, nil, plainRPCError(errors.JSONRPCInvalidRequest, "InvalidRequest"))
		return
	}

	headerVer := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
	sessionHeader := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))

	// Unsupported protocol version reported in the MCP-Protocol-Version header.
	if headerVer != "" && !isSupportedVersion(headerVer) {
		e := errors.New("MC_PRO101").WithDetail("unsupported MCP protocol version")
		writeSuzumeProtocolError(w, http.StatusBadRequest, idRaw, e, map[string]any{
			"supported": SupportedVersions(), "requested": headerVer,
		})
		return
	}

	// Legacy initialize: negotiate down to a supported Legacy version (or
	// answer 2026-07-28 stateless when the client asks for the modern revision).
	if method == "initialize" && headerVer != ModernVersion {
		h.handleInitialize(w, r, idRaw, paramsObj, ident, false)
		return
	}

	modern := headerVer == ModernVersion || (headerVer == "" && sessionHeader == "")
	if modern {
		meta, clientCaps, ok := h.validateModern(w, r, idRaw, method, headerVer, paramsObj)
		if !ok {
			return
		}
		_ = meta
		if method == "initialize" {
			writeRPCResult(w, idRaw, initializeResult(ModernVersion))
			return
		}
		h.dispatch(w, r, ident, true, idRaw, method, paramsObj, clientCaps)
		return
	}

	// Legacy stateful path: a valid Mcp-Session-Id is required.
	sess := h.lookupSession(sessionHeader, ident.PrincipalID)
	if sess == nil {
		writeSessionNotFound(w, idRaw)
		return
	}
	if headerVer != "" && headerVer != sess.ProtocolVersion {
		e := errors.New("MC_PRO102").WithDetail("MCP-Protocol-Version does not match the negotiated Legacy session version")
		writeSuzumeProtocolError(w, http.StatusBadRequest, idRaw, e, nil)
		return
	}
	if headerVer == "" {
		w.Header().Set("MCP-Protocol-Version", sess.ProtocolVersion)
	}
	h.dispatch(w, r, ident, false, idRaw, method, paramsObj, sess.ClientCapabilities)
}

func validRPCID(raw json.RawMessage) bool {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return false
	}
	switch v.(type) {
	case string, float64, nil:
		return true
	}
	return false
}

// validateModern checks the 2026-07-28 stateless requirements: the _meta
// protocol field plus the MCP-Protocol-Version / Mcp-Method / Mcp-Name header
// agreement. Missing or mismatched values answer -32020 MC_PRO102; an
// unsupported _meta protocolVersion answers -32022 MC_PRO101.
func (h *handler) validateModern(w http.ResponseWriter, r *http.Request, id json.RawMessage, method, headerVer string, paramsObj map[string]any) (map[string]any, map[string]any, bool) {
	if headerVer != ModernVersion {
		e := errors.New("MC_PRO102").WithDetail("MCP-Protocol-Version header is required for the 2026-07-28 protocol")
		writeSuzumeProtocolError(w, http.StatusBadRequest, id, e, nil)
		return nil, nil, false
	}
	meta, _ := paramsObj["_meta"].(map[string]any)
	if meta == nil {
		e := errors.New("MC_PRO102").WithDetail("params._meta with protocolVersion is required")
		writeSuzumeProtocolError(w, http.StatusBadRequest, id, e, nil)
		return nil, nil, false
	}
	metaProto, _ := meta["protocolVersion"].(string)
	metaProto = strings.TrimSpace(metaProto)
	if metaProto == "" {
		e := errors.New("MC_PRO102").WithDetail("params._meta.protocolVersion is required")
		writeSuzumeProtocolError(w, http.StatusBadRequest, id, e, nil)
		return nil, nil, false
	}
	if !isSupportedVersion(metaProto) {
		e := errors.New("MC_PRO101").WithDetail("unsupported MCP protocol version")
		writeSuzumeProtocolError(w, http.StatusBadRequest, id, e, map[string]any{
			"supported": SupportedVersions(), "requested": metaProto,
		})
		return nil, nil, false
	}
	if metaProto != ModernVersion {
		e := errors.New("MC_PRO102").WithDetail("params._meta.protocolVersion does not match MCP-Protocol-Version")
		writeSuzumeProtocolError(w, http.StatusBadRequest, id, e, nil)
		return nil, nil, false
	}
	if got := strings.TrimSpace(r.Header.Get("Mcp-Method")); got == "" || got != method {
		e := errors.New("MC_PRO102").WithDetail("Mcp-Method header is missing or does not match the request method")
		writeSuzumeProtocolError(w, http.StatusBadRequest, id, e, nil)
		return nil, nil, false
	}
	paramsName, _ := paramsObj["name"].(string)
	paramsName = strings.TrimSpace(paramsName)
	headerName := strings.TrimSpace(r.Header.Get("Mcp-Name"))
	if paramsName != "" {
		if headerName == "" || headerName != paramsName {
			e := errors.New("MC_PRO102").WithDetail("Mcp-Name header is missing or does not match params.name")
			writeSuzumeProtocolError(w, http.StatusBadRequest, id, e, nil)
			return nil, nil, false
		}
	} else if headerName != "" {
		e := errors.New("MC_PRO102").WithDetail("Mcp-Name header is present but the request has no params.name")
		writeSuzumeProtocolError(w, http.StatusBadRequest, id, e, nil)
		return nil, nil, false
	}
	var caps map[string]any
	if cc, ok := meta["clientCapabilities"].(map[string]any); ok {
		caps = cc
	}
	return meta, caps, true
}

func writeSuzumeProtocolError(w http.ResponseWriter, status int, id json.RawMessage, e *errors.Error, extra map[string]any) {
	writeRPCError(w, status, id, suzumeRPCError(e, extra))
}

func writeSessionNotFound(w http.ResponseWriter, id json.RawMessage) {
	e := errors.New("MC_PRO301").WithDetail("MCP session does not exist or has expired")
	writeRPCError(w, http.StatusNotFound, id, suzumeRPCError(e, nil))
}

func initializeResult(protocolVersion string) map[string]any {
	return map[string]any{
		"protocolVersion": protocolVersion,
		"capabilities": map[string]any{
			"tools": map[string]any{"listChanged": false},
		},
		"serverInfo": map[string]any{"name": "SuzumeMCP", "version": serverVersion},
	}
}

// handleInitialize implements initialize: Legacy requests negotiate down to a
// supported Legacy version and receive a fresh Mcp-Session-Id; a request for
// 2026-07-28 (or modern=true) answers the stateless result with no session.
func (h *handler) handleInitialize(w http.ResponseWriter, r *http.Request, id json.RawMessage, paramsObj map[string]any, ident core.MCPIdentity, modern bool) {
	if modern {
		writeRPCResult(w, id, initializeResult(ModernVersion))
		return
	}
	reqVersion, _ := paramsObj["protocolVersion"].(string)
	reqVersion = strings.TrimSpace(reqVersion)
	if reqVersion == "" {
		e := errors.New("MC_TOL101").WithDetail("params.protocolVersion is required")
		writeSuzumeProtocolError(w, http.StatusOK, id, e, nil)
		return
	}
	if reqVersion == ModernVersion {
		writeRPCResult(w, id, initializeResult(ModernVersion))
		return
	}
	negotiated := LegacyVersions[0]
	if isLegacyVersion(reqVersion) {
		negotiated = reqVersion
	}
	caps := map[string]any{}
	if c, ok := paramsObj["capabilities"].(map[string]any); ok {
		caps = c
	}
	sid, err := newSessionID()
	if err != nil {
		writeRPCError(w, http.StatusInternalServerError, id, plainRPCError(errors.JSONRPCInternalError, "InternalError"))
		return
	}
	now := h.clock.Now()
	h.mu.Lock()
	// Opportunistically prune expired sessions.
	for k, s := range h.sessions {
		if now.After(s.ExpiresAt) {
			delete(h.sessions, k)
		}
	}
	h.sessions[sid] = &mcpSession{
		ID: sid, PrincipalID: ident.PrincipalID, ProtocolVersion: negotiated,
		ClientCapabilities: caps, CreatedAt: now, ExpiresAt: now.Add(legacySessionTTL),
	}
	h.mu.Unlock()
	w.Header().Set("Mcp-Session-Id", sid)
	w.Header().Set("MCP-Protocol-Version", negotiated)
	writeRPCResult(w, id, initializeResult(negotiated))
}

func newSessionID() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "mcp_sess_" + hex.EncodeToString(b[:]), nil
}

func (h *handler) lookupSession(sid, principalID string) *mcpSession {
	if sid == "" {
		return nil
	}
	now := h.clock.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sessions[sid]
	if s == nil {
		return nil
	}
	if now.After(s.ExpiresAt) {
		delete(h.sessions, sid)
		return nil
	}
	if s.PrincipalID != principalID {
		return nil
	}
	return s
}

func (h *handler) deleteSession(sid string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.sessions[sid]; !ok {
		return false
	}
	delete(h.sessions, sid)
	return true
}

// dispatch executes one JSON-RPC method. modern is true for 2026-07-28
// stateless requests, false for Legacy stateful requests.
func (h *handler) dispatch(w http.ResponseWriter, r *http.Request, ident core.MCPIdentity, modern bool, id json.RawMessage, method string, paramsObj map[string]any, clientCaps map[string]any) {
	ctx := r.Context()
	switch method {
	case "ping":
		writeRPCResult(w, id, map[string]any{})
		return
	case "tools/list":
		aiEnabled := h.cfg.MCP.AIToolsEnabled || h.core.MCPRuntimeFeatures(ctx)
		devOps := h.core.MCPExperimentalFeatures(ctx)
		aliases := h.core.MCPAliases(ctx)
		writeRPCResult(w, id, map[string]any{"tools": wireTools(exposedTools(aiEnabled, devOps, aliases))})
		return
	case "tools/call":
		h.handleToolsCall(w, ctx, ident, modern, id, paramsObj, clientCaps)
		return
	case "resources/list", "resources/read", "resources/templates/list", "prompts/list", "prompts/get":
		e := errors.New("MC_TOL301").WithDetail("the requested resource or prompt does not exist")
		writeSuzumeProtocolError(w, protocolErrorStatus(errors.JSONRPCInvalidParams, modern), id, e, nil)
		return
	default:
		writeRPCError(w, protocolErrorStatus(errors.JSONRPCMethodNotFound, modern), id,
			plainRPCError(errors.JSONRPCMethodNotFound, "MethodNotFound"))
		return
	}
}

func (h *handler) handleToolsCall(w http.ResponseWriter, ctx context.Context, ident core.MCPIdentity, modern bool, id json.RawMessage, paramsObj map[string]any, clientCaps map[string]any) {
	name, _ := paramsObj["name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		e := errors.New("MC_TOL101").WithDetail("params.name is required for tools/call")
		writeSuzumeProtocolError(w, http.StatusOK, id, e, nil)
		return
	}
	aiEnabled := h.cfg.MCP.AIToolsEnabled || h.core.MCPRuntimeFeatures(ctx)
	devOps := h.core.MCPExperimentalFeatures(ctx)
	aliases := h.core.MCPAliases(ctx)
	tools := exposedTools(aiEnabled, devOps, aliases)
	tool, ok := findTool(tools, name)
	if !ok {
		e := errors.New("MC_TOL301").WithDetail("unknown tool")
		writeSuzumeProtocolError(w, protocolErrorStatus(errors.JSONRPCInvalidParams, modern), id, e, nil)
		return
	}
	args := map[string]any{}
	if rawArgs, present := paramsObj["arguments"]; present && rawArgs != nil {
		m, isObj := rawArgs.(map[string]any)
		if !isObj {
			e := errors.New("MC_TOL101").WithDetail("arguments must be a JSON object")
			writeSuzumeProtocolError(w, http.StatusOK, id, e, nil)
			return
		}
		args = m
	}
	if msg := validateArguments(tool.InputSchema, args); msg != "" {
		e := errors.New("MC_TOL101").WithDetail(msg)
		writeSuzumeProtocolError(w, http.StatusOK, id, e, nil)
		return
	}
	if len(tool.RequiredCapabilities) > 0 {
		missing := make([]string, 0)
		for _, capName := range tool.RequiredCapabilities {
			if !hasCapability(clientCaps, capName) {
				missing = append(missing, capName)
			}
		}
		if len(missing) > 0 {
			e := errors.New("MC_PRO103").WithDetail("required client capability is not declared")
			writeSuzumeProtocolError(w, http.StatusBadRequest, id, e, map[string]any{"requiredCapabilities": missing})
			return
		}
	}
	callArgs := args
	if op, isDev := devOpFor(devOps, name); isDev {
		callArgs = make(map[string]any, len(args)+1)
		for k, v := range args {
			callArgs[k] = v
		}
		callArgs["_op"] = op
	}
	// The tool execution runs under the mcp.tool_timeout_sec deadline. A call
	// that reaches that deadline (whether it returned a result or an error) is
	// reported as result.isError: true with MC_TOL901, never a JSON-RPC error.
	callCtx, cancel := context.WithTimeout(ctx, h.toolTimeout)
	out, e := h.callTool(callCtx, ident.PrincipalID, name, callArgs)
	timedOut := stderrors.Is(callCtx.Err(), context.DeadlineExceeded)
	cancel()
	if timedOut {
		writeRPCResult(w, id, errors.ToolErrorResult(errors.New("MC_TOL901").WithDetail("tool execution exceeded the deadline")))
		return
	}
	if e != nil {
		// Every tool-execution failure is result.isError: true with HTTP 200
		// and the common error JSON string in content[0].text.
		writeRPCResult(w, id, errors.ToolErrorResult(e))
		return
	}
	writeRPCResult(w, id, h.successResult(ctx, ident.PrincipalID, name, out))
}

func hasCapability(caps map[string]any, name string) bool {
	if caps == nil {
		return false
	}
	v, ok := caps[name]
	if !ok || v == nil {
		return false
	}
	if b, isBool := v.(bool); isBool {
		return b
	}
	return true
}

type toolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content []toolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

func (h *handler) successResult(ctx context.Context, principalID, tool string, out any) any {
	text, err := json.Marshal(out)
	if err != nil {
		return errors.ToolErrorResult(errors.New("SV_SYS902"))
	}
	if len(text) > maxInlineResultBytes {
		ref, e := h.core.MCPRefResult(ctx, principalID, tool, text)
		if e != nil {
			return errors.ToolErrorResult(e)
		}
		if ref != nil {
			refText, _ := json.Marshal(ref)
			return toolResult{Content: []toolContent{{Type: "text", Text: string(refText)}}}
		}
	}
	return toolResult{Content: []toolContent{{Type: "text", Text: string(text)}}}
}

// ---------------------------------------------------------------- GET /mcp (SSE)

func (h *handler) handleGet(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	headerVer := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
	sessionHeader := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if headerVer != ModernVersion && sessionHeader != "" {
		if h.lookupSession(sessionHeader, ident.PrincipalID) == nil {
			writeSessionNotFound(w, nil)
			return
		}
	}
	flusher, canFlush := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, err := io.WriteString(w, ": connected\n\n"); err != nil {
		return
	}
	if canFlush {
		flusher.Flush()
	}
	ticker := time.NewTicker(h.heartbeat)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
	}
}

// ---------------------------------------------------------------- DELETE /mcp

func (h *handler) handleDelete(w http.ResponseWriter, r *http.Request) {
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	headerVer := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
	if headerVer == ModernVersion {
		// Stateless 2026-07-28 has no session to end; MC_PRO301 is never
		// emitted for modern requests.
		w.Header().Set("Allow", "GET, POST")
		errors.WriteHTTP(w, errors.New("SV_REQ302").WithDetail("DELETE /mcp is only valid for Legacy stateful sessions"))
		return
	}
	sessionHeader := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	if h.lookupSession(sessionHeader, ident.PrincipalID) == nil {
		writeSessionNotFound(w, nil)
		return
	}
	h.deleteSession(sessionHeader)
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"terminated": true})
}
