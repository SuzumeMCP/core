package mcpentry

import (
	"bytes"
	"context"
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
	"github.com/SuzumeMCP/server/internal/guides"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

type mcpEnv struct {
	t      *testing.T
	ctx    context.Context
	clock  *platform.FakeClock
	cfg    *config.Config
	st     *store.Store
	kek    *crypto.KEK
	core   *core.App
	pr     *principals.Service
	jobs   *jobs.Service
	nodeID string
	tokens map[string]string
	router http.Handler
}

type envOpt func(*config.Config)

func withStaticBearerDisabled(c *config.Config) { c.MCP.StaticBearerEnabled = false }
func withAIToolsEnabled(c *config.Config)       { c.MCP.AIToolsEnabled = true }

func newMCPEnv(t *testing.T, mods ...envOpt) *mcpEnv {
	t.Helper()
	return newMCPEnvWith(t, nil, mods...)
}

// newMCPEnvWith is newMCPEnv with a hook to adjust the mcpentry Options given
// to Register (for example an injected tools/call deadline or tool executor).
func newMCPEnvWith(t *testing.T, regMod func(*Options), mods ...envOpt) *mcpEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	cfg := config.Default()
	cfg.PublicURL = "https://suzume.example"
	for _, m := range mods {
		m(cfg)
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
	principalSeed := []store.Principal{
		{ID: "owner_1", Kind: "owner", Name: "alice", DisplayName: "Alice", Status: "active", IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now},
		{ID: "ai_1", Kind: "ai", Name: "ai-one", DisplayName: "AI One", Status: "active", CreatedAt: now, UpdatedAt: now},
		{ID: "ai_no", Kind: "ai", Name: "ai-nogrant", DisplayName: "No Grant", Status: "active", CreatedAt: now, UpdatedAt: now},
		{ID: "ai_2", Kind: "ai", Name: "ai-two", DisplayName: "AI Two", Status: "active", CreatedAt: now, UpdatedAt: now},
		{ID: "node_n1", Kind: "node", Name: "node-n1", Status: "active", CreatedAt: now, UpdatedAt: now},
	}
	for _, p := range principalSeed {
		if err := st.CreatePrincipal(ctx, p); err != nil {
			t.Fatalf("CreatePrincipal(%s): %v", p.ID, err)
		}
	}
	grant := func(id, rules string) {
		if _, changed, err := st.PutPrincipalGrants(ctx, store.PrincipalGrants{
			PrincipalID: id, RulesJSON: rules, UpdatedAt: now,
		}, `"1"`); err != nil || !changed {
			t.Fatalf("PutPrincipalGrants(%s): changed=%v err=%v", id, changed, err)
		}
	}
	grant("owner_1", `[{"resource":"*","pattern":"*","effect":"allow"}]`)
	grant("ai_1", `[
		{"resource":"server_file.read","pattern":"/server/**","effect":"allow"},
		{"resource":"server_file.write","pattern":"/server/**","effect":"allow"},
		{"resource":"server_file.delete","pattern":"/server/**","effect":"allow"},
		{"resource":"server_file.share","pattern":"/server/**","effect":"allow"},
		{"resource":"node.operation","pattern":"*","effect":"allow"},
		{"resource":"node_file.write","pattern":"/nodes/node_n1/**","effect":"allow"},
		{"resource":"command.run","pattern":"*","effect":"allow"},
		{"resource":"board.*","pattern":"*","effect":"allow"}
	]`)
	grant("ai_2", `[{"resource":"board.*","pattern":"*","effect":"allow"}]`)

	const nodeID = "node_n1"
	if err := st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		_, err := tx.NodeInsert(ctx, nodeID, "node-n1", "windows", 0, 2, 0, "active", 1, now)
		return err
	}); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	// Declare every official std.* operation (auto-approved inside the pairing
	// window). The input schema is intentionally omitted so the mapping test
	// exercises the enqueue/authz path with minimal arguments.
	official, err := snp.LoadOfficialOperations()
	if err != nil {
		t.Fatalf("LoadOfficialOperations: %v", err)
	}
	var decls []store.ManifestOperationDecl
	for _, name := range stdOps22 {
		o, ok := official[name]
		if !ok {
			t.Fatalf("official operation %s missing", name)
		}
		decl := store.ManifestOperationDecl{
			OpName: name, OperationHash: o.Hash, OfficialHash: o.Hash,
		}
		// PR-E5: the node path tests validate std.fs.stat/read/write args
		// against the official operations.json input_schema (as production
		// does for an official manifest).
		if name == "std.fs.stat" || name == "std.fs.read" || name == "std.fs.write" {
			var raw struct {
				InputSchema json.RawMessage `json:"input_schema"`
			}
			if jerr := json.Unmarshal(o.Raw, &raw); jerr != nil || len(raw.InputSchema) == 0 {
				t.Fatalf("official operation %s has no input_schema: %v", name, jerr)
			}
			decl.InputSchemaJSON = string(raw.InputSchema)
		}
		decls = append(decls, decl)
	}
	// A non-std dev.* operation stays pending (not auto-approved).
	decls = append(decls,
		store.ManifestOperationDecl{OpName: "dev.acme.echo", OperationHash: "sha256:pending",
			Risk: "read", InputSchemaJSON: `{"type":"object","properties":{}}`, OutputSchemaJSON: `{}`},
		store.ManifestOperationDecl{OpName: "x.acme.probe", OperationHash: "sha256:xprobe", Risk: "read"},
	)
	if err := st.NodeManifestPut(ctx, store.ManifestPutParams{
		NodeID: nodeID, ManifestHash: "sha256:test", RawJSON: `{}`, DocsJSON: `{}`, Now: now, Operations: decls,
	}); err != nil {
		t.Fatalf("NodeManifestPut: %v", err)
	}
	// PR-E5: declared mounts used by the Node file path tests (NodeManifestPut
	// replaces node_mounts, so they are seeded after it): /c and /docs are rw
	// with if_match support, /ro is read-only and /legacy is rw without
	// if_match support (NP_OPS718).
	if err := st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		mounts := []struct {
			mount  string
			access string
			ifm    int
		}{
			{"/c", "rw", 1}, {"/docs", "rw", 1}, {"/ro", "ro", 1}, {"/legacy", "rw", 0},
		}
		for _, m := range mounts {
			if _, err := tx.NodeMountInsert(ctx, nodeID, m.mount, "posix", 1, m.access, m.ifm, 0, now); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed node mounts: %v", err)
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
	nodeSvc, err := nodes.NewService(nodes.Options{Store: st, Clock: clock, KEK: kek, ServerKeys: keys})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	if _, ae := nodeSvc.ApproveOperation(ctx, nodeID, "x.acme.probe", "owner_1", true, "test"); ae != nil {
		t.Fatalf("ApproveOperation(x.acme.probe): %v", ae)
	}
	grSvc := guardrails.New(st, clock, nil)
	gdSvc := guides.New(st, clock, nil)
	eng := authz.New(st, clock)
	auditor := audit.NewRecorder(clock)
	evSvc, err := events.New(events.Options{Store: st, Clock: clock})
	if err != nil {
		t.Fatalf("events.New: %v", err)
	}
	jobSvc, err := jobs.New(jobs.Options{Store: st, Clock: clock, Authz: eng, Events: evSvc})
	if err != nil {
		t.Fatalf("jobs.New: %v", err)
	}
	filesSvc, err := files.New(files.Options{Store: st, Clock: clock, Authz: eng, Config: cfg, IPHashSalt: salt, Trust: cfg.ProxyTrust()})
	if err != nil {
		t.Fatalf("files.New: %v", err)
	}
	boardSvc, err := board.New(board.Options{Store: st, Clock: clock, Events: evSvc, Authz: eng})
	if err != nil {
		t.Fatalf("board.New: %v", err)
	}
	app, err := core.New(core.Options{
		OAuth: oauthSvc, Principals: prSvc, ConsoleAuth: csvc, Auditor: auditor, Clock: clock, Logger: logger,
		Guardrails: grSvc, Guides: gdSvc, Nodes: nodeSvc, Authz: eng, Store: st, Jobs: jobSvc, Files: filesSvc,
		Events: evSvc, Board: boardSvc, KEK: kek,
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	tokens := map[string]string{}
	for _, id := range []string{"owner_1", "ai_1", "ai_no", "ai_2"} {
		issued, perr := prSvc.IssueToken(ctx, id, principals.TokenIssueInput{Audience: "mcp", Scope: "mcp"})
		if perr != nil {
			t.Fatalf("IssueToken %s: %v", id, perr)
		}
		tokens[id] = issued.Token
	}
	apiIssued, perr := prSvc.IssueToken(ctx, "ai_1", principals.TokenIssueInput{Audience: "api", Scope: "api"})
	if perr != nil {
		t.Fatalf("IssueToken api: %v", perr)
	}
	tokens["api_aud"] = apiIssued.Token
	// OAuth access tokens (aud=mcp accepted, aud=api refused on /mcp).
	accessMCP, perr := prSvc.IssueToken(ctx, "ai_1", principals.TokenIssueInput{Audience: "mcp", Scope: "mcp", TokenType: "access"})
	if perr != nil {
		t.Fatalf("IssueToken access mcp: %v", perr)
	}
	tokens["ai_1_access_mcp"] = accessMCP.Token
	accessAPI, perr := prSvc.IssueToken(ctx, "ai_1", principals.TokenIssueInput{Audience: "api", Scope: "api", TokenType: "access"})
	if perr != nil {
		t.Fatalf("IssueToken access api: %v", perr)
	}
	tokens["ai_1_access_api"] = accessAPI.Token

	rt := httpapi.NewRouter(httpapi.Options{Config: cfg, Clock: clock})
	regOpts := Options{Config: cfg, Clock: clock, Logger: logger, Core: app}
	if regMod != nil {
		regMod(&regOpts)
	}
	if err := Register(rt, regOpts); err != nil {
		t.Fatalf("Register: %v", err)
	}
	e := &mcpEnv{
		t: t, ctx: ctx, clock: clock, cfg: cfg, st: st, kek: kek, core: app, pr: prSvc, jobs: jobSvc,
		nodeID: nodeID, tokens: tokens, router: rt.Handler(),
	}
	return e
}

// stdOps22 is the complete official std.* operation list of SNP v0.2.0.
var stdOps22 = []string{
	"std.node.ping", "std.node.info",
	"std.fs.list", "std.fs.stat", "std.fs.read", "std.fs.write", "std.fs.mkdir", "std.fs.move", "std.fs.delete",
	"std.shell.exec",
	"std.desktop.monitors", "std.desktop.windows", "std.desktop.elements", "std.desktop.screenshot", "std.desktop.window",
	"std.input.send", "std.input.send_screen",
	"std.clipboard.get", "std.clipboard.set", "std.kvm.power",
	"std.model.list", "std.model.generate",
}

// ---------------------------------------------------------------- HTTP helpers

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	} `json:"error"`
}

// modernHeaders returns valid 2026-07-28 headers for method/name.
func modernHeaders(method, name string) map[string]string {
	h := map[string]string{
		"MCP-Protocol-Version": ModernVersion,
		"Mcp-Method":           method,
	}
	if name != "" {
		h["Mcp-Name"] = name
	}
	return h
}

// modernBody builds a modern JSON-RPC body with _meta.protocolVersion and
// optional clientCapabilities.
func modernBody(id int, method string, params map[string]any, clientCaps map[string]any) []byte {
	if params == nil {
		params = map[string]any{}
	}
	meta := map[string]any{"protocolVersion": ModernVersion}
	if clientCaps != nil {
		meta["clientCapabilities"] = clientCaps
	}
	params["_meta"] = meta
	body := map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}
	b, _ := json.Marshal(body)
	return b
}

func (e *mcpEnv) do(method, path string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Host = "suzume.example"
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func (e *mcpEnv) auth(tokenKey string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + e.tokens[tokenKey]}
}

// modernCall posts one 2026-07-28 tools/call request.
func (e *mcpEnv) modernCall(tokenKey, tool string, args map[string]any, caps map[string]any) (*httptest.ResponseRecorder, rpcEnvelope) {
	e.t.Helper()
	h := e.auth(tokenKey)
	for k, v := range modernHeaders("tools/call", tool) {
		h[k] = v
	}
	body := modernBody(1, "tools/call", map[string]any{"name": tool, "arguments": args}, caps)
	rec := e.do(http.MethodPost, "/mcp", body, h)
	return rec, decodeEnvelope(e.t, rec.Body.Bytes())
}

// modernToolsList performs a modern tools/list.
func (e *mcpEnv) modernToolsList(tokenKey string) (*httptest.ResponseRecorder, rpcEnvelope) {
	e.t.Helper()
	h := e.auth(tokenKey)
	for k, v := range modernHeaders("tools/list", "") {
		h[k] = v
	}
	rec := e.do(http.MethodPost, "/mcp", modernBody(2, "tools/list", nil, nil), h)
	return rec, decodeEnvelope(e.t, rec.Body.Bytes())
}

func decodeEnvelope(t *testing.T, body []byte) rpcEnvelope {
	t.Helper()
	var env rpcEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("response is not JSON-RPC: %v (%s)", err, body)
	}
	return env
}

// toolText extracts content[0].text from a tools/call result JSON.
func toolText(t *testing.T, env rpcEnvelope) string {
	t.Helper()
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(env.Result, &res); err != nil {
		t.Fatalf("result is not a tools/call result: %v (%s)", err, env.Result)
	}
	if len(res.Content) != 1 || res.Content[0].Type != "text" {
		t.Fatalf("content = %+v", res.Content)
	}
	return res.Content[0].Text
}

// toolErrorCode returns the common error JSON code of a result.isError:true
// tool result, and asserts that the result really is an error result.
func toolErrorCode(t *testing.T, env rpcEnvelope) string {
	t.Helper()
	var res struct {
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(env.Result, &res); err != nil {
		t.Fatalf("result not JSON: %v", err)
	}
	if !res.IsError {
		t.Fatalf("result is not isError:true: %s", env.Result)
	}
	text := toolText(t, env)
	var obj struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal([]byte(text), &obj); err != nil {
		t.Fatalf("content[0].text is not common error JSON: %v (%q)", err, text)
	}
	if obj.Code == "" {
		t.Fatalf("error JSON has no code: %q", text)
	}
	return obj.Code
}

// auditActions returns the recorded audit_logs rows (newest first).
func (e *mcpEnv) auditLogs() []store.AuditLogRecord {
	e.t.Helper()
	rows, err := e.st.ListAuditLogs(e.ctx, 200)
	if err != nil {
		e.t.Fatalf("ListAuditLogs: %v", err)
	}
	return rows
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func hasSubstring(s, sub string) bool { return strings.Contains(s, sub) }

func coreActor(id string) core.Actor {
	return core.Actor{Type: audit.ActorOwner, ID: id, PrincipalID: id}
}
