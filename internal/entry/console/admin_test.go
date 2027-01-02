package consoleentry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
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
	"github.com/SuzumeMCP/server/internal/store"
)

// adminEnv is the consoleEnv extended with the PR-11 services (guardrails,
// guides, nodes, authz, store) wired through core.App, exactly as
// cmd/suzumemcp serves them.
type adminEnv struct {
	*consoleEnv
	nodes      *nodes.Service
	guardrails *guardrails.Service
	guides     *guides.Service
	jobs       *jobs.Service
	files      *files.Service
	events     *events.Service
	board      *board.Service
	core       *core.App
}

func newAdminEnv(t *testing.T) *adminEnv {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	cfg := config.Default()
	cfg.PublicURL = testOrigin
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
		ID: testAdminID, Kind: "owner", Name: testAdminNm, Status: "active",
		IsConsoleAdmin: true, CreatedAt: now, UpdatedAt: now,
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
	keys, err := st.LoadAndVerifyKeys(ctx, kek)
	if err != nil {
		t.Fatalf("LoadAndVerifyKeys: %v", err)
	}
	salt := bytes.Repeat([]byte{0x5a}, 32)
	svc, err := consoleauth.NewService(consoleauth.Options{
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
	nodeSvc, err := nodes.NewService(nodes.Options{Store: st, Clock: clock, KEK: kek, ServerKeys: keys})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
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
	filesSvc, err := files.New(files.Options{
		Store: st, Clock: clock, Authz: eng, Config: cfg, IPHashSalt: salt, Trust: cfg.ProxyTrust(),
	})
	if err != nil {
		t.Fatalf("files.New: %v", err)
	}
	boardSvc, err := board.New(board.Options{Store: st, Clock: clock, Events: evSvc, Authz: eng})
	if err != nil {
		t.Fatalf("board.New: %v", err)
	}
	app, err := core.New(core.Options{
		OAuth: oauthSvc, Principals: prSvc, ConsoleAuth: svc, Auditor: auditor, Clock: clock,
		Guardrails: grSvc, Guides: gdSvc, Nodes: nodeSvc, Authz: eng, Store: st, Jobs: jobSvc, Files: filesSvc,
		Events: evSvc, Board: boardSvc,
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	router := httpapi.NewRouter(httpapi.Options{Config: cfg, Clock: clock})
	if err := Register(router, Options{Config: cfg, Clock: clock, Service: svc, OAuth: oauthSvc, Principals: prSvc, Auditor: auditor, Core: app}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	env := &consoleEnv{t: t, ctx: ctx, clock: clock, cfg: cfg, st: st, kek: kek, svc: svc, oauth: oauthSvc, prSvc: prSvc, auditor: auditor, router: router}
	return &adminEnv{consoleEnv: env, nodes: nodeSvc, guardrails: grSvc, guides: gdSvc, jobs: jobSvc, files: filesSvc, events: evSvc, board: boardSvc, core: app}
}

// seedNode creates an active node through the pairing approval store path
// (what nodes.Approve does) and returns its id.
func (e *adminEnv) seedNode(id string) string {
	e.t.Helper()
	now := e.clock.Now().Unix()
	ctx := e.ctx
	if err := e.st.PairingCreate(ctx, store.Pairing{PairingID: "pair_" + id, NodeCommit: "commit", NodeNonce: "nn", ServerNonce: "sn", ServerKeyID: e.nodes.ServerKeyID(), Status: store.PairingCommitted, CreatedAt: now, ExpiresAt: now + 600, Name: id}); err != nil {
		e.t.Fatalf("PairingCreate: %v", err)
	}
	if ok, err := e.st.PairingMarkRevealed(ctx, "pair_"+id, "a2V5", "nn", now); err != nil || !ok {
		e.t.Fatalf("PairingMarkRevealed: ok=%v err=%v", ok, err)
	}
	spki := make([]byte, 91)
	spki[0] = 0x30
	if err := e.st.CreateNodeFromPairing(ctx, store.ApproveNodeParams{PairingID: "pair_" + id, NodeID: id, Name: id, KeyID: "kid_" + id, JKT: "jkt_" + id, PublicKeySPKI: spki, ApprovedBy: testAdminID, Now: now}); err != nil {
		e.t.Fatalf("CreateNodeFromPairing: %v", err)
	}
	return id
}

func (e *adminEnv) login() (*loginState, []byte) {
	e.t.Helper()
	secret := randomSecret(e.t)
	e.seedTOTP("totp_admin_1", secret)
	return e.loginWithTOTP(secret), secret
}

// TestAdminReauthRequiredEndpoints covers the acceptance criterion: the
// reauth-required endpoints refuse a missing, reused and mismatched token
// with 403 CO_AUT202.
func TestAdminReauthRequiredEndpoints(t *testing.T) {
	e := newAdminEnv(t)
	ls, secret := e.login()
	nodeID := e.seedNode("node_r1")

	// ---- stops.release (single use, target-bound) ----
	rec := e.do(http.MethodPost, PathStops, `{"scope":"node","target_id":"`+nodeID+`","reason":"drill"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /stops = %d %s", rec.Code, rec.Body.String())
	}
	stopID := decodeBody(t, rec)["id"].(string)

	rec = e.do(http.MethodDelete, "/console/v0/stops/"+stopID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("DELETE /stops without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	tok := e.reauth(ls, secret, consoleauth.ScopeStopsRelease, stopID)
	rec = e.do(http.MethodDelete, "/console/v0/stops/"+stopID, "", withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /stops with reauth = %d %s", rec.Code, rec.Body.String())
	}
	// Reusing the single-use token is refused.
	rec = e.do(http.MethodDelete, "/console/v0/stops/"+stopID, "", withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("reused stops.release token = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	// A token issued for another stop id does not release this one.
	rec = e.do(http.MethodPost, PathStops, `{"scope":"node","target_id":"`+nodeID+`"}`, ls.secureHeaders(), ls.cookie)
	stop2 := decodeBody(t, rec)["id"].(string)
	other := e.reauth(ls, secret, consoleauth.ScopeStopsRelease, stopID)
	rec = e.do(http.MethodDelete, "/console/v0/stops/"+stop2, "", withReauth(ls, other), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("mismatched target stops.release token = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}

	// ---- guardrails.write (reusable within TTL) ----
	doc := `{"deny_paths":["/etc"],"command_rules":[]}`
	noReauth := ls.secureHeaders()
	noReauth["If-Match"] = `"0"`
	rec = e.do(http.MethodPut, PathGuardrails, doc, noReauth, ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("PUT /guardrails without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	gtok := e.reauth(ls, secret, consoleauth.ScopeGuardrailsWrite, "")
	h := withReauth(ls, gtok)
	h["If-Match"] = `"0"`
	rec = e.do(http.MethodPut, PathGuardrails, doc, h, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /guardrails with reauth = %d %s", rec.Code, rec.Body.String())
	}
	// The same reusable token works again for the same action scope.
	h2 := withReauth(ls, gtok)
	h2["If-Match"] = `"1"`
	rec = e.do(http.MethodPut, PathGuardrails, `{"deny_paths":["/etc","/root"],"command_rules":[]}`, h2, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("second PUT /guardrails with the same reusable token = %d %s", rec.Code, rec.Body.String())
	}
	// ...but not for another action scope.
	h3 := withReauth(ls, gtok)
	h3["If-Match"] = `"2"`
	rec = e.do(http.MethodPut, PathSettings, `{}`, h3, ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("guardrails token used for settings = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	// Guardrail rule CRUD also requires guardrails.write.
	rec = e.do(http.MethodPost, PathGuardrailRule, `{"kind":"deny_path","scope":"global","pattern":"/secret"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("POST guardrails rule without reauth = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, PathGuardrailRule, `{"kind":"deny_path","scope":"global","pattern":"/secret"}`, withReauth(ls, gtok), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST guardrails rule with reauth = %d %s", rec.Code, rec.Body.String())
	}

	// ---- nodes.revoke ----
	rec = e.do(http.MethodDelete, "/console/v0/nodes/"+nodeID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("DELETE /nodes without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	rtok := e.reauth(ls, secret, consoleauth.ScopeNodesRevoke, "")
	rec = e.do(http.MethodDelete, "/console/v0/nodes/"+nodeID, "", withReauth(ls, rtok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /nodes with reauth = %d %s", rec.Code, rec.Body.String())
	}

	// ---- manifest.approve ----
	devOp := map[string]any{"name": "dev.acme.echo", "input_schema": map[string]any{"type": "object", "properties": map[string]any{}}}
	manBody, _ := json.Marshal(map[string]any{"operations": []any{devOp}})
	node2 := e.seedNode("node_r2")
	if _, pe := e.nodes.ManifestPut(e.ctx, node2, manBody); pe != nil {
		t.Fatalf("ManifestPut: %v", pe)
	}
	opPath := "/console/v0/nodes/" + node2 + "/manifest/operations/dev.acme.echo"
	rec = e.do(http.MethodPut, opPath, `{"decision":"approve"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("manifest operation approve without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	mtok := e.reauth(ls, secret, consoleauth.ScopeManifestApprove, "")
	rec = e.do(http.MethodPut, opPath, `{"decision":"approve"}`, withReauth(ls, mtok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("manifest operation approve with reauth = %d %s", rec.Code, rec.Body.String())
	}
	if got := decodeBody(t, rec)["status"]; got != "approved" {
		t.Errorf("approved operation status = %v", got)
	}
}

// TestSettingsAndGuardrailsIfMatchHTTP covers the 412 SV_REQ402 optimistic
// locking over HTTP.
func TestSettingsAndGuardrailsIfMatchHTTP(t *testing.T) {
	e := newAdminEnv(t)
	ls, secret := e.login()
	stok := e.reauth(ls, secret, consoleauth.ScopeSettingsWrite, "")

	rec := e.do(http.MethodGet, PathSettings, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"0"` {
		t.Fatalf("GET /settings = %d etag=%q %s", rec.Code, rec.Header().Get("ETag"), rec.Body.String())
	}
	body := `{"share_enabled":false,"share_max_hits":7,"share_ttl_sec":60,"storage_max_bytes":1048576,"screenshot_ttl_sec":60,"screenshot_max_count":5,"content_max_bytes":1048576,"events_max_bytes_per_job":1024,"max_events_per_job":50,"audit_retention_sec":0}`
	rec = e.do(http.MethodPut, PathSettings, body, withReauth(ls, stok), ls.cookie)
	if rec.Code != http.StatusPreconditionFailed || errorCodeFrom(t, rec.Body.String()) != "SV_REQ402" {
		t.Fatalf("PUT /settings without If-Match = %d %s, want 412 SV_REQ402", rec.Code, rec.Body.String())
	}
	h := withReauth(ls, stok)
	h["If-Match"] = `"5"`
	rec = e.do(http.MethodPut, PathSettings, body, h, ls.cookie)
	if rec.Code != http.StatusPreconditionFailed || errorCodeFrom(t, rec.Body.String()) != "SV_REQ402" {
		t.Fatalf("PUT /settings with stale If-Match = %d %s, want 412 SV_REQ402", rec.Code, rec.Body.String())
	}
	h["If-Match"] = `"0"`
	rec = e.do(http.MethodPut, PathSettings, body, h, ls.cookie)
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"1"` {
		t.Fatalf("PUT /settings = %d etag=%q %s", rec.Code, rec.Header().Get("ETag"), rec.Body.String())
	}
	// The old ETag is now refused.
	h["If-Match"] = `"0"`
	rec = e.do(http.MethodPut, PathSettings, body, h, ls.cookie)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("PUT /settings with old ETag after success = %d, want 412", rec.Code)
	}

	// guardrails: If-Match required as well.
	gtok := e.reauth(ls, secret, consoleauth.ScopeGuardrailsWrite, "")
	gh := withReauth(ls, gtok)
	rec = e.do(http.MethodPut, PathGuardrails, `{"deny_paths":["/etc"]}`, gh, ls.cookie)
	if rec.Code != http.StatusPreconditionFailed || errorCodeFrom(t, rec.Body.String()) != "SV_REQ402" {
		t.Fatalf("PUT /guardrails without If-Match = %d %s, want 412 SV_REQ402", rec.Code, rec.Body.String())
	}
	gh["If-Match"] = `"0"`
	rec = e.do(http.MethodPut, PathGuardrails, `{"deny_paths":["/etc"]}`, gh, ls.cookie)
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"1"` {
		t.Fatalf("PUT /guardrails = %d etag=%q %s", rec.Code, rec.Header().Get("ETag"), rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathGuardrails, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"/etc"`) {
		t.Errorf("GET /guardrails = %d %s", rec.Code, rec.Body.String())
	}
}

// TestFeaturesChangeSetsProtocolReload covers the acceptance criterion: a
// features change is visible in the next heartbeat as protocol_reload: true
// (once).
func TestFeaturesChangeSetsProtocolReload(t *testing.T) {
	e := newAdminEnv(t)
	ls, secret := e.login()
	nodeID := e.seedNode("node_f1")

	// Baseline heartbeat: no reload flag.
	hb, he := e.nodes.Heartbeat(e.ctx, nodeID, nodes.HeartbeatRequest{})
	if he != nil {
		t.Fatalf("Heartbeat: %v", he)
	}
	if hb.ProtocolReload {
		t.Fatalf("baseline heartbeat already has protocol_reload")
	}

	ftok := e.reauth(ls, secret, consoleauth.ScopeFeaturesWrite, "")
	h := withReauth(ls, ftok)
	h["If-Match"] = `"0"`
	rec := e.do(http.MethodPut, PathFeatures, `{"experimental_features":{"dev.acme.echo":true}}`, h, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /features = %d %s", rec.Code, rec.Body.String())
	}
	hb, he = e.nodes.Heartbeat(e.ctx, nodeID, nodes.HeartbeatRequest{})
	if he != nil {
		t.Fatalf("Heartbeat after features change: %v", he)
	}
	if !hb.ProtocolReload {
		t.Errorf("heartbeat after features change: protocol_reload = false, want true")
	}
	// One-shot: the next heartbeat is back to false.
	hb, _ = e.nodes.Heartbeat(e.ctx, nodeID, nodes.HeartbeatRequest{})
	if hb.ProtocolReload {
		t.Errorf("protocol_reload was not one-shot")
	}
	// Features PUT without If-Match is 412.
	rec = e.do(http.MethodPut, PathFeatures, `{"experimental_features":{}}`, withReauth(ls, ftok), ls.cookie)
	if rec.Code != http.StatusPreconditionFailed || errorCodeFrom(t, rec.Body.String()) != "SV_REQ402" {
		t.Errorf("PUT /features without If-Match = %d %s, want 412 SV_REQ402", rec.Code, rec.Body.String())
	}
}

// TestNodeDocsQuarantinedUntilApprovedHTTP is the acceptance criterion: a
// node_docs entry never appears in any guides endpoint before a human
// approves it; after approval it is promoted into guides.
func TestNodeDocsQuarantinedUntilApprovedHTTP(t *testing.T) {
	e := newAdminEnv(t)
	ls, secret := e.login()
	nodeID := e.seedNode("node_g1")
	content := "# Node guide\nBody from node."
	sum := sha256.Sum256([]byte(content))
	hash := "sha256:" + hex.EncodeToString(sum[:])
	manBody, _ := json.Marshal(map[string]any{
		"operations": []any{map[string]any{"name": "dev.acme.echo", "input_schema": map[string]any{"type": "object", "properties": map[string]any{}}}},
		"docs":       []any{map[string]any{"id": "overview", "title": "Overview", "format": "markdown", "content": content, "hash": hash}},
	})
	if _, pe := e.nodes.ManifestPut(e.ctx, nodeID, manBody); pe != nil {
		t.Fatalf("ManifestPut: %v", pe)
	}

	// Before approval: no guides endpoint exposes the doc.
	rec := e.do(http.MethodGet, PathGuides, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("GET /guides before approval = %d %s, want []", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathGuideProposals, "", ls.secureHeaders(), ls.cookie)
	if !strings.Contains(rec.Body.String(), "[]") {
		t.Errorf("GET /guides/proposals = %s", rec.Body.String())
	}
	// The manifest view lists the doc as pending (quarantined).
	rec = e.do(http.MethodGet, "/console/v0/nodes/"+nodeID+"/manifest", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET manifest = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"status":"pending"`) {
		t.Errorf("manifest view does not show the pending doc: %s", rec.Body.String())
	}

	// Approve: requires manifest.approve reauth and promotes to guides.
	docPath := "/console/v0/nodes/" + nodeID + "/manifest/docs/overview"
	rec = e.do(http.MethodPut, docPath, `{"decision":"approve"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("doc approve without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	mtok := e.reauth(ls, secret, consoleauth.ScopeManifestApprove, "")
	rec = e.do(http.MethodPut, docPath, `{"decision":"approve"}`, withReauth(ls, mtok), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("doc approve = %d %s", rec.Code, rec.Body.String())
	}
	res := decodeBody(t, rec)
	if res["promoted"] != true || res["status"] != "approved" || res["guide_id"] == "" {
		t.Fatalf("doc approval response = %v", res)
	}
	rec = e.do(http.MethodGet, PathGuides, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Body from node.") {
		t.Fatalf("GET /guides after approval = %d %s", rec.Code, rec.Body.String())
	}
	// guides_list (approved only) used by the AI-facing side also returns it.
	approved, ge := e.guides.ListApproved(e.ctx)
	if ge != nil || len(approved) != 1 || approved[0].SourceNodeID != nodeID {
		t.Errorf("ListApproved = %+v %v", approved, ge)
	}
	// The new hash of the same doc is quarantined again: no second guide and
	// the existing guides still show only the approved content.
	newContent := content + "\nMORE (unapproved)"
	newSum := sha256.Sum256([]byte(newContent))
	newHash := "sha256:" + hex.EncodeToString(newSum[:])
	manBody2, _ := json.Marshal(map[string]any{
		"operations": []any{map[string]any{"name": "dev.acme.echo", "input_schema": map[string]any{"type": "object", "properties": map[string]any{}}}},
		"docs":       []any{map[string]any{"id": "overview", "title": "Overview", "format": "markdown", "content": newContent, "hash": newHash}},
	})
	if _, pe := e.nodes.ManifestPut(e.ctx, nodeID, manBody2); pe != nil {
		t.Fatalf("ManifestPut 2: %v", pe)
	}
	rec = e.do(http.MethodGet, PathGuides, "", ls.secureHeaders(), ls.cookie)
	if strings.Contains(rec.Body.String(), "MORE (unapproved)") {
		t.Errorf("unapproved doc content leaked into guides: %s", rec.Body.String())
	}
	rec = e.do(http.MethodGet, "/console/v0/nodes/"+nodeID+"/manifest", "", ls.secureHeaders(), ls.cookie)
	if !strings.Contains(rec.Body.String(), `"status":"pending"`) {
		t.Errorf("new doc hash is not pending in the manifest view: %s", rec.Body.String())
	}
}

// TestAdminApprovalsGuidesSignsGroupsAndRequests is a smoke test over the
// remaining PR-11 Console endpoints.
func TestAdminApprovalsGuidesSignsGroupsAndRequests(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()
	nodeID := e.seedNode("node_s1")
	now := e.clock.Now().Unix()

	// approvals
	if err := e.st.CreatePrincipal(e.ctx, store.Principal{ID: "ai_ap1", Kind: "ai", Name: "ai_ap1", Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("CreatePrincipal ai: %v", err)
	}
	if err := e.st.ApprovalCreate(e.ctx, store.Approval{ID: "apr_1", PrincipalID: "ai_ap1", Kind: "command_run", NodeID: nodeID, Operation: "std.shell.exec", RequestJSON: `{"command":"dir"}`, RequestHash: "sha256:abc", CreatedAt: now, ExpiresAt: now + 600}); err != nil {
		t.Fatalf("ApprovalCreate: %v", err)
	}
	rec := e.do(http.MethodGet, PathApprovals, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"apr_1"`) {
		t.Fatalf("GET /approvals = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, "/console/v0/approvals/apr_1", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["request_hash"] != "sha256:abc" {
		t.Fatalf("GET /approvals/apr_1 = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, "/console/v0/approvals/apr_1/decision", `{"decision":"deny","reason":"no"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["status"] != "denied" {
		t.Fatalf("POST approval decision = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, "/console/v0/approvals/apr_1/decision", `{"decision":"approve"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusConflict || errorCodeFrom(t, rec.Body.String()) != "SV_APR401" {
		t.Errorf("deciding twice = %d %s, want 409 SV_APR401", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, "/console/v0/approvals/apr_missing", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "SV_APR301" {
		t.Errorf("missing approval = %d %s, want 404 SV_APR301", rec.Code, rec.Body.String())
	}

	// guides + proposals
	rec = e.do(http.MethodPost, PathGuides, `{"title":"Owner guide","body":"hello"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /guides = %d %s", rec.Code, rec.Body.String())
	}
	gid := decodeBody(t, rec)["id"].(string)
	rec = e.do(http.MethodGet, "/console/v0/guides/"+gid, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["title"] != "Owner guide" {
		t.Errorf("GET guide = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPut, "/console/v0/guides/"+gid, `{"title":"Owner guide v2","body":"hello2"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["title"] != "Owner guide v2" {
		t.Errorf("PUT guide = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathGuideProposals, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Errorf("GET guide proposals = %d", rec.Code)
	}
	rec = e.do(http.MethodDelete, "/console/v0/guides/"+gid, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Errorf("DELETE guide = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, "/console/v0/guides/"+gid, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "CO_RES301" {
		t.Errorf("GET deleted guide = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// node groups: create, list, assign, stop, rename, delete
	rec = e.do(http.MethodPost, PathNodeGroups, `{"name":"lab"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /node-groups = %d %s", rec.Code, rec.Body.String())
	}
	gID := decodeBody(t, rec)["id"].(string)
	rec = e.do(http.MethodPut, "/console/v0/nodes/"+nodeID+"/group", fmt.Sprintf(`{"group_id":%q}`, gID), ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["group_id"] != gID {
		t.Fatalf("PUT node group = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, "/console/v0/node-groups/"+gID+"/stop", `{"reason":"group drill"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusCreated || decodeBody(t, rec)["scope"] != "group" {
		t.Fatalf("POST node-group stop = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathStops, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), gID) {
		t.Errorf("GET /stops does not show the group stop: %s", rec.Body.String())
	}
	rec = e.do(http.MethodPut, "/console/v0/node-groups/"+gID, `{"name":"lab2"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["name"] != "lab2" {
		t.Errorf("PUT node group rename = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathNodeGroups, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"members":1`) {
		t.Errorf("GET /node-groups = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, "/console/v0/node-groups/"+gID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Errorf("DELETE node group = %d %s", rec.Code, rec.Body.String())
	}

	// nodes list/detail
	rec = e.do(http.MethodGet, PathNodes, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), nodeID) {
		t.Errorf("GET /nodes = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, "/console/v0/nodes/"+nodeID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["node_id"] != nodeID {
		t.Errorf("GET /nodes/{id} = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, "/console/v0/nodes/node_missing", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "CO_RES301" {
		t.Errorf("GET missing node = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// pairings list
	rec = e.do(http.MethodGet, PathNodePairings, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "pair_node_s1") {
		t.Errorf("GET /nodes/pairings = %d %s", rec.Code, rec.Body.String())
	}

	// signs
	rec = e.do(http.MethodPut, "/console/v0/signs/"+nodeID, `{"state":"forbidden"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["state"] != "forbidden" {
		t.Errorf("PUT sign = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathSigns, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"forbidden"`) {
		t.Errorf("GET /signs = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, "/console/v0/signs/"+nodeID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["state"] != "free" {
		t.Errorf("DELETE sign = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPut, "/console/v0/signs/"+nodeID, `{"state":"busy"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != "SV_REQ102" {
		t.Errorf("PUT invalid sign state = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}

	// node requests: create directly in the store as a node would, then decide.
	if err := e.st.NodeRequestCreate(e.ctx, store.NodeRequest{ID: "nreq_01TEST00000000000000000001", NodeID: nodeID, RequestKey: "k1", Kind: "approval", PayloadJSON: `{"type":"approval","title":"Run?","options":[{"id":"ok","kind":"allow_once","label":"Allow"},{"id":"no","kind":"reject_once","label":"Reject"}]}`, CreatedAt: now, ExpiresAt: now + 600}); err != nil {
		t.Fatalf("NodeRequestCreate: %v", err)
	}
	rec = e.do(http.MethodGet, PathNodeRequests, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "nreq_01TEST00000000000000000001") {
		t.Fatalf("GET /nodes/requests = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, "/console/v0/nodes/requests/nreq_01TEST00000000000000000001/decision", `{"decision":"approve","option_id":"no"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != "SV_REQ102" {
		t.Errorf("decision/option mismatch = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, "/console/v0/nodes/requests/nreq_01TEST00000000000000000001/decision", `{"decision":"approve","option_id":"ok"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["status"] != "approved" {
		t.Fatalf("node request decision = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, "/console/v0/nodes/requests/nreq_01TEST00000000000000000001/decision", `{"decision":"deny","option_id":"no"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusConflict || errorCodeFrom(t, rec.Body.String()) != "SV_APR401" {
		t.Errorf("deciding twice = %d %s, want 409 SV_APR401", rec.Code, rec.Body.String())
	}
}
