package guardrails

import (
	"context"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

func newSvc(t *testing.T) (*Service, *store.Store, *platform.FakeClock) {
	t.Helper()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return New(st, clock, nil), st, clock
}

// TestSettingsIfMatchOptimisticLock covers the acceptance criterion:
// If-Match is required and a mismatch is 412 SV_REQ402.
func TestSettingsIfMatchOptimisticLock(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newSvc(t)

	cur, e := svc.GetSettings(ctx)
	if e != nil || cur.ETag != `"0"` || cur.Version != 0 {
		t.Fatalf("initial settings = %+v %v", cur, e)
	}
	body := []byte(`{"share_enabled":false,"share_max_hits":5,"share_ttl_sec":3600,"storage_max_bytes":1048576,"screenshot_ttl_sec":60,"screenshot_max_count":10,"content_max_bytes":1048576,"events_max_bytes_per_job":1024,"max_events_per_job":100,"audit_retention_sec":0}`)

	// Missing If-Match -> 412.
	if _, e := svc.PutSettings(ctx, "", body, "owner_1"); e == nil || e.Code != "SV_REQ402" || e.HTTPStatus != 412 {
		t.Fatalf("PUT without If-Match = %v, want 412 SV_REQ402", e)
	}
	// Wrong If-Match -> 412 and nothing changes.
	if _, e := svc.PutSettings(ctx, `"7"`, body, "owner_1"); e == nil || e.Code != "SV_REQ402" {
		t.Fatalf("PUT with wrong If-Match = %v, want SV_REQ402", e)
	}
	if cur, _ := svc.GetSettings(ctx); cur.Version != 0 {
		t.Fatalf("rejected PUT changed the document: %+v", cur)
	}
	// Correct If-Match -> version 1, ETag "1".
	v, e := svc.PutSettings(ctx, `"0"`, body, "owner_1")
	if e != nil {
		t.Fatalf("PUT settings: %v", e)
	}
	if v.Version != 1 || v.ETag != `"1"` || v.Settings.ShareEnabled || v.Settings.ShareMaxHits != 5 {
		t.Fatalf("settings after PUT = %+v", v)
	}
	// The old ETag is now stale.
	if _, e := svc.PutSettings(ctx, `"0"`, body, "owner_1"); e == nil || e.Code != "SV_REQ402" {
		t.Fatalf("PUT with stale ETag = %v, want SV_REQ402", e)
	}
	// Unknown key and out-of-range values are rejected.
	if _, e := svc.PutSettings(ctx, `"1"`, []byte(`{"nope":true}`), "owner_1"); e == nil || e.Code != "SV_REQ102" {
		t.Errorf("unknown setting key = %v, want SV_REQ102", e)
	}
	if _, e := svc.PutSettings(ctx, `"1"`, []byte(`{"share_max_hits":0}`), "owner_1"); e == nil || e.Code != "SV_REQ102" {
		t.Errorf("share_max_hits=0 = %v, want SV_REQ102", e)
	}
	cur, _ = svc.GetSettings(ctx)
	if cur.Version != 1 || cur.Settings.ShareMaxHits != 5 {
		t.Errorf("rejected writes must not change the document: %+v", cur)
	}
}

// TestGuardrailsIfMatchAndRules covers guardrails document optimistic
// locking, validation and rule CRUD.
func TestGuardrailsIfMatchAndRules(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newSvc(t)

	g, e := svc.GetGuardrails(ctx)
	if e != nil || g.ETag != `"0"` || len(g.DenyPaths) != 0 || len(g.Rules) != 0 {
		t.Fatalf("initial guardrails = %+v %v", g, e)
	}
	doc := []byte(`{"deny_paths":["/etc","/home/*/.ssh",{"pattern":"/var/**","actions":["read"]}],"command_rules":["rm -rf*"]}`)
	if _, e := svc.PutGuardrails(ctx, "", doc, "owner_1"); e == nil || e.Code != "SV_REQ402" {
		t.Fatalf("PUT without If-Match = %v, want SV_REQ402", e)
	}
	if _, e := svc.PutGuardrails(ctx, `"9"`, doc, "owner_1"); e == nil || e.Code != "SV_REQ402" {
		t.Fatalf("PUT with wrong If-Match = %v, want SV_REQ402", e)
	}
	v, e := svc.PutGuardrails(ctx, `"0"`, doc, "owner_1")
	if e != nil {
		t.Fatalf("PUT guardrails: %v", e)
	}
	if v.Version != 1 || len(v.DenyPaths) != 3 || len(v.CommandRules) != 1 {
		t.Fatalf("guardrails after PUT = %+v", v)
	}
	// Stale ETag after the successful write.
	if _, e := svc.PutGuardrails(ctx, `"0"`, doc, "owner_1"); e == nil || e.Code != "SV_REQ402" {
		t.Fatalf("PUT with stale ETag = %v, want SV_REQ402", e)
	}
	// Validation: unknown key, relative deny_path, control characters.
	for _, bad := range []string{
		`{"deny_paths":["/etc"],"extra":1}`,
		`{"deny_paths":["relative/path"]}`,
		`{"command_rules":[""]}`,
		`{"deny_paths":["/etc\u0000"]}`,
	} {
		if _, e := svc.PutGuardrails(ctx, `"1"`, []byte(bad), "owner_1"); e == nil || e.Code != "SV_REQ102" {
			t.Errorf("PUT guardrails %s = %v, want SV_REQ102", bad, e)
		}
	}

	// Rule CRUD.
	r, e := svc.CreateRule(ctx, RuleInput{Kind: "deny_path", Scope: "node", TargetID: "node_1", Pattern: "/secret/**", Priority: 5})
	if e != nil {
		t.Fatalf("CreateRule: %v", e)
	}
	if r.ID == "" || !r.Enabled || r.Scope != "node" || r.TargetID != "node_1" {
		t.Fatalf("created rule = %+v", r)
	}
	upd, e := svc.UpdateRule(ctx, r.ID, RuleInput{Pattern: "/secret/top/**", Priority: 9, Enabled: boolPtr(false)})
	if e != nil {
		t.Fatalf("UpdateRule: %v", e)
	}
	if upd.Pattern != "/secret/top/**" || upd.Enabled || upd.Priority != 9 || upd.Kind != "deny_path" {
		t.Fatalf("updated rule = %+v", upd)
	}
	g2, _ := svc.GetGuardrails(ctx)
	if len(g2.Rules) != 1 || g2.Rules[0].ID != r.ID {
		t.Fatalf("guardrails view rules = %+v", g2.Rules)
	}
	if e := svc.DeleteRule(ctx, r.ID); e != nil {
		t.Fatalf("DeleteRule: %v", e)
	}
	if e := svc.DeleteRule(ctx, r.ID); e == nil || e.Code != "CO_RES301" {
		t.Errorf("DeleteRule(again) = %v, want CO_RES301", e)
	}
	if _, e := svc.CreateRule(ctx, RuleInput{Kind: "deny_path", Scope: "principal", Pattern: "/x"}); e == nil || e.Code != "SV_REQ102" {
		t.Errorf("principal scope without target_id = %v, want SV_REQ102", e)
	}
	if _, e := svc.CreateRule(ctx, RuleInput{Kind: "other", Scope: "global", Pattern: "/x"}); e == nil || e.Code != "SV_REQ102" {
		t.Errorf("bad kind = %v, want SV_REQ102", e)
	}
}

func boolPtr(b bool) *bool { return &b }

// TestFeaturesChangedFlagAndIfMatch covers features If-Match and the changed
// flag that drives protocol_reload.
func TestFeaturesChangedFlagAndIfMatch(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newSvc(t)
	f, e := svc.GetFeatures(ctx)
	if e != nil || f.ETag != `"0"` {
		t.Fatalf("initial features = %+v %v", f, e)
	}
	body := []byte(`{"experimental_features":{"dev.acme.echo":true},"mcp":{"ai_tools_enabled":false,"static_bearer_enabled":false}}`)
	if _, _, e := svc.PutFeatures(ctx, "", body, "owner_1"); e == nil || e.Code != "SV_REQ402" {
		t.Fatalf("PUT features without If-Match = %v, want SV_REQ402", e)
	}
	v, changed, e := svc.PutFeatures(ctx, `"0"`, body, "owner_1")
	if e != nil || !changed {
		t.Fatalf("PUT features: changed=%v err=%v", changed, e)
	}
	if v.Version != 1 || !v.Features.ExperimentalFeatures["dev.acme.echo"] {
		t.Fatalf("features after PUT = %+v", v)
	}
	// Same body again: no change -> changed=false (no protocol_reload).
	v2, changed2, e := svc.PutFeatures(ctx, `"1"`, body, "owner_1")
	if e != nil || changed2 || v2.Version != 2 {
		t.Fatalf("identical PUT features: changed=%v version=%d err=%v", changed2, v2.Version, e)
	}
	// Invalid key rejected.
	if _, _, e := svc.PutFeatures(ctx, `"2"`, []byte(`{"experimental_features":{"nodot":true}}`), "owner_1"); e == nil || e.Code != "SV_REQ102" {
		t.Errorf("bad feature key = %v, want SV_REQ102", e)
	}
}

// TestMCPAliasesCRUD covers x.* alias registration validation and deletion.
func TestMCPAliasesCRUD(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newSvc(t)
	view, e := svc.GetMCPAliases(ctx)
	if e != nil || len(view.Aliases) != 0 {
		t.Fatalf("initial aliases = %+v %v", view, e)
	}
	a, e := svc.CreateMCPAlias(ctx, MCPAliasInput{Alias: "echo_tool", Operation: "x.io.example.echo", Description: "echo"}, "owner_1")
	if e != nil {
		t.Fatalf("CreateMCPAlias: %v", e)
	}
	if a.ID == "" || a.Alias != "echo_tool" || a.Operation != "x.io.example.echo" {
		t.Fatalf("alias = %+v", a)
	}
	// Duplicate alias name -> 409 SV_REQ401.
	if _, e := svc.CreateMCPAlias(ctx, MCPAliasInput{Alias: "echo_tool", Operation: "x.io.example.echo2"}, "owner_1"); e == nil || e.Code != "SV_REQ401" {
		t.Errorf("duplicate alias = %v, want SV_REQ401", e)
	}
	// Non x.* / malformed names rejected.
	for _, in := range []MCPAliasInput{
		{Alias: "BadName", Operation: "x.io.example.echo"},
		{Alias: "ok_name", Operation: "std.node.ping"},
		{Alias: "ok_name", Operation: "x.acme.echo"},
	} {
		if _, e := svc.CreateMCPAlias(ctx, in, "owner_1"); e == nil || e.Code != "SV_REQ102" {
			t.Errorf("CreateMCPAlias(%+v) = %v, want SV_REQ102", in, e)
		}
	}
	view, _ = svc.GetMCPAliases(ctx)
	if len(view.Aliases) != 1 {
		t.Fatalf("aliases = %+v", view.Aliases)
	}
	if e := svc.DeleteMCPAlias(ctx, a.ID, "owner_1"); e != nil {
		t.Fatalf("DeleteMCPAlias: %v", e)
	}
	if e := svc.DeleteMCPAlias(ctx, a.ID, "owner_1"); e == nil || e.Code != "CO_RES301" {
		t.Errorf("DeleteMCPAlias(again) = %v, want CO_RES301", e)
	}
	view, _ = svc.GetMCPAliases(ctx)
	if len(view.Aliases) != 0 {
		t.Errorf("aliases after delete = %+v", view.Aliases)
	}
}
