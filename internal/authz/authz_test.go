package authz

import (
	"context"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

func boolPtr(b bool) *bool { return &b }

// baseAllowedRequest is a node-surface request that is allowed by a single
// exact grant; each matrix case perturbs one layer.
func baseAllowedRequest() Request {
	return Request{
		Surface:          SurfaceNode,
		PrincipalID:      "ai_1",
		NodeID:           "node_1",
		Operation:        "std.fs.read",
		OperationStatus:  "approved",
		Path:             "/nodes/node_1/c/Users/me/report.txt",
		PathMode:         PathModePOSIX,
		Resource:         "node_file.read",
		DisabledPatterns: []string{},
		Stops:            []Stop{},
		Guardrails:       []Guardrail{},
		Grants: []GrantRule{
			{Resource: "node_file.read", Pattern: "/nodes/*", Effect: EffectAllow},
		},
	}
}

// TestPriorityMatrixIsTheAcceptanceMatrix is the priority matrix test:
// disabled / stop / sign / guardrail / grant / default each return the
// expected code and layer.
func TestPriorityMatrixIsTheAcceptanceMatrix(t *testing.T) {
	allow := baseAllowedRequest()
	if d := Evaluate(allow); !d.Allowed || d.Effect != EffectAllow || d.Code != "" || d.Layer != "" {
		t.Fatalf("baseline request not allowed: %+v", d)
	}

	cases := []struct {
		name     string
		mutate   func(*Request)
		allowed  bool
		code     string
		layer    string
		approval bool
	}{
		{
			name:   "default deny (no grant)",
			mutate: func(r *Request) { r.Grants = []GrantRule{} },
			code:   "NP_AUT205", layer: errors.LayerGrant,
		},
		{
			name:   "default deny on the server surface",
			mutate: func(r *Request) { r.Surface = SurfaceServer; r.Grants = []GrantRule{} },
			code:   "SV_AUT201", layer: errors.LayerGrant,
		},
		{
			name: "grant deny",
			mutate: func(r *Request) {
				r.Grants = []GrantRule{{Resource: "node_file.read", Pattern: "/nodes/**", Effect: EffectDeny}}
			},
			code: "NP_AUT205", layer: errors.LayerGrant,
		},
		{
			name: "grant approve is not an error (approval required)",
			mutate: func(r *Request) {
				r.Grants = []GrantRule{{Resource: "node_file.read", Pattern: "/nodes/**", Effect: EffectApprove}}
			},
			code: "", layer: errors.LayerApproval, approval: true,
		},
		{
			name: "grant approve with Approval=approved allows",
			mutate: func(r *Request) {
				r.Grants = []GrantRule{{Resource: "node_file.read", Pattern: "/nodes/**", Effect: EffectApprove}}
				r.Approval = ApprovalApproved
			},
			allowed: true,
		},
		{
			name: "approval denied is SV_APR201 (layer approval)",
			mutate: func(r *Request) {
				r.Approval = ApprovalDenied
			},
			code: "SV_APR201", layer: errors.LayerApproval,
		},
		{
			name: "guardrail deny_path (node surface)",
			mutate: func(r *Request) {
				r.Guardrails = []Guardrail{{Kind: GuardrailDenyPath, Pattern: "/nodes/node_1/c/Users/**", Enabled: true}}
			},
			code: "NP_AUT205", layer: errors.LayerGuardrail,
		},
		{
			name: "guardrail deny_path (server surface)",
			mutate: func(r *Request) {
				r.Surface = SurfaceServer
				r.Guardrails = []Guardrail{{Kind: GuardrailDenyPath, Pattern: "/nodes/node_1/c/Users/**", Enabled: true}}
			},
			code: "SV_GRD201", layer: errors.LayerGuardrail,
		},
		{
			name: "guardrail command_rule (server surface)",
			mutate: func(r *Request) {
				r.Surface = SurfaceServer
				r.Operation = ""
				r.Resource = "command.run"
				r.Command = "rm -rf /"
				r.Grants = []GrantRule{{Resource: "command.run", Pattern: "*", Effect: EffectAllow}}
				r.Guardrails = []Guardrail{{Kind: GuardrailCommandRule, Pattern: "rm -rf*", Enabled: true}}
			},
			code: "SV_GRD202", layer: errors.LayerGuardrail,
		},
		{
			name: "disabled guardrail is ignored",
			mutate: func(r *Request) {
				r.Guardrails = []Guardrail{{Kind: GuardrailDenyPath, Pattern: "/nodes/**", Enabled: false}}
			},
			allowed: true,
		},
		{
			name:   "sign forbidden",
			mutate: func(r *Request) { r.Sign = "forbidden" },
			code:   "NP_AUT205", layer: errors.LayerSign,
		},
		{
			name:    "sign in_use does not deny",
			mutate:  func(r *Request) { r.Sign = "in_use" },
			allowed: true,
		},
		{
			name:   "operation-level stop (node surface)",
			mutate: func(r *Request) { r.Stops = []Stop{{ID: "stop_1", Scope: StopOperation, TargetID: "std.fs.read"}} },
			code:   "NP_AUT205", layer: errors.LayerStop,
		},
		{
			name: "operation-level stop (server surface)",
			mutate: func(r *Request) {
				r.Surface = SurfaceServer
				r.Stops = []Stop{{ID: "stop_1", Scope: StopOperation, TargetID: "std.fs.read"}}
			},
			code: "SV_GRD203", layer: errors.LayerStop,
		},
		{
			name:   "node-wide stop is NP_AUT207",
			mutate: func(r *Request) { r.Stops = []Stop{{ID: "stop_1", Scope: StopNode, TargetID: "node_1"}} },
			code:   "NP_AUT207", layer: errors.LayerStop,
		},
		{
			name: "group stop is NP_AUT207",
			mutate: func(r *Request) {
				r.NodeGroupID = "ng_1"
				r.Stops = []Stop{{ID: "stop_1", Scope: StopGroup, TargetID: "ng_1"}}
			},
			code: "NP_AUT207", layer: errors.LayerStop,
		},
		{
			name:   "stop all is NP_AUT207",
			mutate: func(r *Request) { r.Stops = []Stop{{ID: "stop_1", Scope: StopAll}} },
			code:   "NP_AUT207", layer: errors.LayerStop,
		},
		{
			name:   "principal stop is SV_GRD203",
			mutate: func(r *Request) { r.Stops = []Stop{{ID: "stop_1", Scope: StopPrincipal, TargetID: "ai_1"}} },
			code:   "SV_GRD203", layer: errors.LayerStop,
		},
		{
			name:    "expired stop is ignored",
			mutate:  func(r *Request) { r.Now = 1000; r.Stops = []Stop{{ID: "stop_1", Scope: StopAll, ExpiresAt: 999}} },
			allowed: true,
		},
		{
			name:    "stop for another node does not deny",
			mutate:  func(r *Request) { r.Stops = []Stop{{ID: "stop_1", Scope: StopNode, TargetID: "node_2"}} },
			allowed: true,
		},
		{
			name:   "disabled[] kill switch operation pattern",
			mutate: func(r *Request) { r.DisabledPatterns = []string{"std.fs.*"} },
			code:   "NP_AUT205", layer: errors.LayerDisabled,
		},
		{
			name:   "disabled[] kill switch exact operation",
			mutate: func(r *Request) { r.DisabledPatterns = []string{"std.fs.read"} },
			code:   "NP_AUT205", layer: errors.LayerDisabled,
		},
		{
			name:    "disabled[] for another operation does not deny",
			mutate:  func(r *Request) { r.DisabledPatterns = []string{"std.shell.*"} },
			allowed: true,
		},
		{
			name:   "principal disabled is SV_AUT203",
			mutate: func(r *Request) { r.PrincipalStatus = "disabled" },
			code:   "SV_AUT203", layer: errors.LayerDisabled,
		},
		{
			name:   "server feature disabled is SV_AUT204",
			mutate: func(r *Request) { r.Surface = SurfaceServer; r.FeatureDisabled = "feature is off" },
			code:   "SV_AUT204", layer: errors.LayerDisabled,
		},
		{
			name:   "unapproved operation is a grant-layer denial",
			mutate: func(r *Request) { r.CheckOperationApproval = true; r.OperationStatus = "pending" },
			code:   "NP_AUT205", layer: errors.LayerGrant,
		},
		{
			name: "operation_hash differs from approved_hash is NP_JOB502 (layer approval)",
			mutate: func(r *Request) {
				r.CheckOperationApproval = true
				r.OperationHash = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
				r.ApprovedHash = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
			},
			code:  "NP_JOB502",
			layer: errors.LayerApproval,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := allow
			req.Grants = append([]GrantRule(nil), allow.Grants...)
			tc.mutate(&req)
			d := Evaluate(req)
			if d.Allowed != tc.allowed {
				t.Fatalf("Allowed = %v, want %v (decision %+v)", d.Allowed, tc.allowed, d)
			}
			if tc.allowed {
				return
			}
			if d.ApprovalRequired != tc.approval {
				t.Errorf("ApprovalRequired = %v, want %v", d.ApprovalRequired, tc.approval)
			}
			if d.Code != tc.code {
				t.Errorf("Code = %q, want %q", d.Code, tc.code)
			}
			if d.Layer != tc.layer {
				t.Errorf("Layer = %q, want %q", d.Layer, tc.layer)
			}
			if tc.approval {
				// An approval wait is not an error: no code, no typed error.
				if d.Effect != EffectApprove {
					t.Errorf("Effect = %q, want approve", d.Effect)
				}
				if d.Err != nil {
					t.Errorf("approval decision carries an error: %v", d.Err)
				}
				return
			}
			if d.Err == nil {
				t.Fatalf("decision has no typed error")
			}
			if d.Err.Code != tc.code {
				t.Errorf("Err.Code = %q, want %q", d.Err.Code, tc.code)
			}
			if d.Effect != EffectDeny {
				t.Errorf("Effect = %q, want deny", d.Effect)
			}
			if d.Err.Layer != tc.layer && tc.code != "SV_APR201" {
				t.Errorf("Err.Layer = %q, want %q", d.Err.Layer, tc.layer)
			}
		})
	}
}

// TestNPForbiddenLayerPriorityTable is the table test of the single layer
// resolution of NP_AUT205: disabled -> stop -> sign -> guardrail -> grant,
// and "approval" never wins a slot.
func TestNPForbiddenLayerPriorityTable(t *testing.T) {
	type layers struct {
		disabled, stop, sign, guardrail, grant bool
	}
	cases := []struct {
		name  string
		in    layers
		layer string
	}{
		{"all five", layers{true, true, true, true, true}, errors.LayerDisabled},
		{"stop+sign+guardrail+grant", layers{false, true, true, true, true}, errors.LayerStop},
		{"sign+guardrail+grant", layers{false, false, true, true, true}, errors.LayerSign},
		{"guardrail+grant", layers{false, false, false, true, true}, errors.LayerGuardrail},
		{"grant only", layers{false, false, false, false, true}, errors.LayerGrant},
		{"disabled+grant", layers{true, false, false, false, true}, errors.LayerDisabled},
		{"sign+grant", layers{false, false, true, false, true}, errors.LayerSign},
		{"stop+grant", layers{false, true, false, false, true}, errors.LayerStop},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := baseAllowedRequest()
			// Make every granted effect a deny so the grant cause applies when
			// requested, and clear it otherwise.
			if tc.in.grant {
				req.Grants = []GrantRule{{Resource: "node_file.read", Pattern: "/nodes/**", Effect: EffectDeny}}
			} else {
				req.Grants = []GrantRule{{Resource: "node_file.read", Pattern: "/nodes/**", Effect: EffectAllow}}
			}
			if tc.in.disabled {
				req.DisabledPatterns = []string{"std.fs.read"}
			}
			if tc.in.stop {
				req.Stops = []Stop{{Scope: StopOperation, TargetID: "std.fs.read"}}
			}
			if tc.in.sign {
				req.Sign = "forbidden"
			}
			if tc.in.guardrail {
				req.Guardrails = []Guardrail{{Kind: GuardrailDenyPath, Pattern: "/nodes/**", Enabled: true}}
			}
			d := Evaluate(req)
			if d.Allowed || d.Code != "NP_AUT205" {
				t.Fatalf("decision = %+v, want NP_AUT205 denial", d)
			}
			if d.Layer != tc.layer {
				t.Errorf("layer = %q, want %q (causes %v)", d.Layer, tc.layer, d.Causes)
			}
			if d.Layer == errors.LayerApproval {
				t.Errorf("NP_AUT205 must never resolve to the approval layer")
			}
			if d.Err == nil || d.Err.Layer != tc.layer {
				t.Errorf("Err.Layer = %v, want %q", d.Err, tc.layer)
			}
			// The priority order of the errors package agrees.
			if got := errors.ResolveNPForbiddenLayer(d.Causes...); got != tc.layer {
				t.Errorf("ResolveNPForbiddenLayer(%v) = %q, want %q", d.Causes, got, tc.layer)
			}
		})
	}
}

// TestGrantsDeepestWinsThenDenyOverApproveOverAllow checks the grants order:
// deepest pattern first; at equal depth deny > approve > allow.
func TestGrantsDeepestWinsThenDenyOverApproveOverAllow(t *testing.T) {
	req := baseAllowedRequest()
	req.Grants = []GrantRule{
		{Resource: "node_file.read", Pattern: "/nodes/*", Effect: EffectDeny},
		{Resource: "node_file.read", Pattern: "/nodes/node_1/c/**", Effect: EffectAllow},
	}
	if d := Evaluate(req); !d.Allowed {
		t.Errorf("deeper allow must win over shallower deny: %+v", d)
	}

	req.Grants = []GrantRule{
		{Resource: "node_file.read", Pattern: "/nodes/node_1/c/**", Effect: EffectAllow},
		{Resource: "node_file.read", Pattern: "/nodes/node_1/c/**", Effect: EffectDeny},
	}
	if d := Evaluate(req); d.Allowed || d.Layer != errors.LayerGrant {
		t.Errorf("deny must win over allow at equal depth: %+v", d)
	}

	req.Grants = []GrantRule{
		{Resource: "node_file.read", Pattern: "/nodes/node_1/c/**", Effect: EffectAllow},
		{Resource: "node_file.read", Pattern: "/nodes/node_1/c/**", Effect: EffectApprove},
	}
	if d := Evaluate(req); d.ApprovalRequired == false || d.Effect != EffectApprove {
		t.Errorf("approve must win over allow at equal depth: %+v", d)
	}

	req.Grants = []GrantRule{
		{Resource: "node_file.read", Pattern: "/nodes/node_1/c/**", Effect: EffectApprove},
		{Resource: "node_file.read", Pattern: "/nodes/node_1/c/**", Effect: EffectDeny},
	}
	if d := Evaluate(req); d.Allowed || d.Layer != errors.LayerGrant {
		t.Errorf("deny must win over approve at equal depth: %+v", d)
	}

	// A grant for another resource does not match.
	req.Grants = []GrantRule{{Resource: "node_file.write", Pattern: "/nodes/**", Effect: EffectAllow}}
	if d := Evaluate(req); d.Allowed || d.Code != "NP_AUT205" {
		t.Errorf("resource mismatch must default deny: %+v", d)
	}
	// A grant scoped to another scope does not match.
	req.Scope = "board.read"
	req.Grants = []GrantRule{{Resource: "node_file.read", Pattern: "/nodes/**", Effect: EffectAllow, Scope: "mcp"}}
	if d := Evaluate(req); d.Allowed {
		t.Errorf("scope mismatch must not match: %+v", d)
	}
}

// TestPathModeAndCaseSensitivity covers path_mode native requiring node_id
// (SV_FIL102), invalid path_mode, traversal rejection and case_sensitive
// driven matching (no unconditional ToLower).
func TestPathModeAndCaseSensitivity(t *testing.T) {
	req := baseAllowedRequest()
	req.PathMode = PathModeNative
	req.NodeID = ""
	d := Evaluate(req)
	if d.Allowed || d.Code != "SV_FIL102" || d.Layer != errors.LayerProtocol {
		t.Errorf("native without node_id = %+v, want SV_FIL102", d)
	}

	req.NodeID = "node_1"
	req.Path = `C:\Users\me\Report.txt`
	req.PathStyle = PathStyleWindows
	req.CaseSensitive = boolPtr(false)
	req.Guardrails = []Guardrail{{Kind: GuardrailDenyPath, Pattern: "C:/users/me/report.txt", Enabled: true}}
	req.Grants = []GrantRule{{Resource: "node_file.read", Pattern: "C:/**", Effect: EffectAllow}}
	if d := Evaluate(req); d.Allowed || d.Layer != errors.LayerGuardrail {
		t.Errorf("case-insensitive native deny_path = %+v, want guardrail denial", d)
	}
	// Same path, case-sensitive: the lower-case rule does not match the
	// capitalised path (case folding happens only when case_sensitive=false).
	req.CaseSensitive = boolPtr(true)
	req.Guardrails = []Guardrail{{Kind: GuardrailDenyPath, Pattern: "C:/users/me/report.txt", Enabled: true}}
	if d := Evaluate(req); !d.Allowed {
		t.Errorf("case-sensitive path must not match the lower-case rule: %+v", d)
	}
	// Direct NormalizePath checks.
	if p, e := NormalizePath(`C:\Users\Me\File.TXT`, PathModeNative, true, PathStyleWindows); e != nil || p != "C:/Users/Me/File.TXT" {
		t.Errorf("case-sensitive native normalisation = %q %v", p, e)
	}
	if p, e := NormalizePath(`C:\Users\Me\File.TXT`, PathModeNative, false, PathStyleWindows); e != nil || p != "c:/users/me/file.txt" {
		t.Errorf("case-insensitive native normalisation = %q %v", p, e)
	}
	if p, e := NormalizePath("/a//b/./c/../d", PathModePOSIX, true, ""); e != nil || p != "/a/b/d" {
		t.Errorf("posix clean = %q %v", p, e)
	}
	if _, e := NormalizePath("/../etc/passwd", PathModePOSIX, true, ""); e == nil || e.Code != "SV_FIL101" {
		t.Errorf("traversal above root = %v, want SV_FIL101", e)
	}
	if _, e := NormalizePath("relative/path", PathModePOSIX, true, ""); e == nil || e.Code != "SV_FIL101" {
		t.Errorf("relative posix = %v, want SV_FIL101", e)
	}
	if _, e := NormalizePath("a/b", PathModeNative, true, PathStylePOSIX); e == nil || e.Code != "SV_FIL101" {
		t.Errorf("relative native = %v, want SV_FIL101", e)
	}
	req.PathMode = "weird"
	if d := Evaluate(req); d.Code != "SV_FIL102" {
		t.Errorf("invalid path_mode = %+v, want SV_FIL102", d)
	}
}

// TestMatchPath covers the deny-path glob semantics: descendants of a
// matched path, ** across segments, * within a segment, whole-segment
// prefix matching.
func TestMatchPath(t *testing.T) {
	cases := []struct {
		pattern, path string
		cs            bool
		want          bool
	}{
		{"/etc", "/etc", true, true},
		{"/etc", "/etc/passwd", true, true},
		{"/etc", "/etcetera", true, false},
		{"/etc/**", "/etc/ssh/sshd_config", true, true},
		{"/etc/**", "/etc", true, true},
		{"/home/*/secret", "/home/alice/secret/notes.txt", true, true},
		{"/home/*/secret", "/home/alice/public/notes.txt", true, false},
		{"/home/*/secret", "/home/alice/bob/secret", true, false},
		{"C:/Users/*/.ssh", "C:/Users/Me/.SSH/id_rsa", false, true},
		{"C:/Users/*/.ssh", "C:/Users/Me/.SSH/id_rsa", true, false},
		{"/**", "/anything/at/all", true, true},
		{"/", "/anything", true, true},
		{"/data/?.bin", "/data/a.bin", true, true},
		{"/data/?.bin", "/data/ab.bin", true, false},
	}
	for _, tc := range cases {
		if got := MatchPath(tc.pattern, tc.path, tc.cs); got != tc.want {
			t.Errorf("MatchPath(%q, %q, cs=%v) = %v, want %v", tc.pattern, tc.path, tc.cs, got, tc.want)
		}
	}
}

// TestSymlinkRealPathReevaluation covers the symlink re-evaluation hook: a
// path that looks allowed is denied once its real path falls under a deny
// rule.
func TestSymlinkRealPathReevaluation(t *testing.T) {
	req := baseAllowedRequest()
	req.Path = "/nodes/node_1/c/home/link"
	req.Guardrails = []Guardrail{{Kind: GuardrailDenyPath, Pattern: "/nodes/node_1/c/etc/**", Enabled: true}}
	req.Grants = []GrantRule{{Resource: "node_file.read", Pattern: "/nodes/node_1/c/**", Effect: EffectAllow}}
	if d := Evaluate(req); !d.Allowed {
		t.Fatalf("baseline denied: %+v", d)
	}
	req.ResolveSymlink = func(p string) (string, error) { return "/nodes/node_1/c/etc/shadow", nil }
	d := Evaluate(req)
	if d.Allowed || d.Layer != errors.LayerGuardrail {
		t.Errorf("symlink-resolved path must be denied by the guardrail: %+v", d)
	}
	if d.RealPath != "/nodes/node_1/c/etc/shadow" {
		t.Errorf("RealPath = %q", d.RealPath)
	}
	req.ResolveSymlink = nil
	req.Guardrails = nil
	req.Grants = []GrantRule{{Resource: "node_file.read", Pattern: "/nodes/node_1/c/allowed/**", Effect: EffectAllow}}
	req.ResolveSymlink = func(p string) (string, error) { return "/nodes/node_1/c/forbidden/secret", nil }
	if d := Evaluate(req); d.Allowed || d.Layer != errors.LayerGrant {
		t.Errorf("symlink-resolved path must be re-evaluated against grants: %+v", d)
	}
}

// ---------------------------------------------------------------- engine

func newAuthzStore(t *testing.T) (*store.Store, *platform.FakeClock) {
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
	return st, clock
}

func seedGrants(t *testing.T, st *store.Store, principalID, rules string) {
	t.Helper()
	ctx := context.Background()
	now := int64(1798513200)
	if err := st.CreatePrincipal(ctx, store.Principal{ID: principalID, Kind: "ai", Name: "p_" + principalID, Status: "active", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("CreatePrincipal: %v", err)
	}
	if _, changed, err := st.PutPrincipalGrants(ctx, store.PrincipalGrants{PrincipalID: principalID, RulesJSON: rules, UpdatedAt: now}, `"1"`); err != nil || !changed {
		t.Fatalf("PutPrincipalGrants: changed=%v err=%v", changed, err)
	}
}

// TestEngineLoadsPolicyFromStoreAndRechecksForDelivery covers the store-backed
// Evaluate: kill switch, stops, guardrails (doc + table), grants and the
// delivery-time re-evaluation and $suzume_ref resolution re-evaluation.
func TestEngineLoadsPolicyFromStoreAndRechecksForDelivery(t *testing.T) {
	ctx := context.Background()
	st, clock := newAuthzStore(t)
	now := clock.Now().Unix()
	seedGrants(t, st, "ai_1", `[{"resource":"node_file.read","pattern":"/nodes/node_1/c/**","effect":"allow"}]`)

	eng := New(st, clock)
	req := Request{
		Surface: SurfaceNode, PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.fs.read",
		OperationStatus: "approved", Path: "/nodes/node_1/c/Users/me/a.txt", Resource: "node_file.read",
	}
	if d := eng.Evaluate(ctx, req); !d.Allowed {
		t.Fatalf("allowed baseline denied: %+v", d)
	}

	// Guardrail document deny_path.
	docETag := `"0"`
	if _, err := st.ConfigDocPut(ctx, "guardrails", `{"deny_paths":["/nodes/node_1/c/Users/**"],"command_rules":["curl*"]}`, docETag, "owner", now); err != nil {
		t.Fatalf("ConfigDocPut guardrails: %v", err)
	}
	if d := eng.Evaluate(ctx, req); d.Allowed || d.Layer != errors.LayerGuardrail || d.Code != "NP_AUT205" {
		t.Fatalf("guardrail doc deny_path not applied: %+v", d)
	}
	// Clearing the doc restores the allow; a guardrails table rule now denies.
	if _, err := st.ConfigDocPut(ctx, "guardrails", `{"deny_paths":[],"command_rules":[]}`, `"1"`, "owner", now); err != nil {
		t.Fatalf("ConfigDocPut guardrails 2: %v", err)
	}
	if err := st.GuardrailCreate(ctx, store.Guardrail{ID: "gr_1", Kind: "deny_path", Scope: "node", TargetID: "node_1", Pattern: "/nodes/node_1/c/Users/me/*", Priority: 1, Enabled: true, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("GuardrailCreate: %v", err)
	}
	if d := eng.Evaluate(ctx, req); d.Allowed || d.Layer != errors.LayerGuardrail {
		t.Fatalf("guardrail table rule not applied: %+v", d)
	}
	if _, err := st.GuardrailDelete(ctx, "gr_1"); err != nil {
		t.Fatalf("GuardrailDelete: %v", err)
	}

	// Kill switch.
	if err := st.SNPSyncKillSwitch(ctx, []string{"std.fs.read"}, "sha256:x", now); err != nil {
		t.Fatalf("SNPSyncKillSwitch: %v", err)
	}
	if d := eng.Evaluate(ctx, req); d.Allowed || d.Layer != errors.LayerDisabled {
		t.Fatalf("kill switch not applied: %+v", d)
	}
	if err := st.SNPSyncKillSwitch(ctx, nil, "sha256:x", now); err != nil {
		t.Fatalf("SNPSyncKillSwitch clear: %v", err)
	}

	// Delivery-time re-evaluation: add a stop AFTER the request was formed.
	if err := st.StopCreate(ctx, store.Stop{ID: "stop_1", Scope: "node", TargetID: "node_1", CreatedAt: now, CreatedBy: "owner"}); err != nil {
		t.Fatalf("StopCreate: %v", err)
	}
	if d := eng.Evaluate(ctx, req); d.Allowed || d.Code != "NP_AUT207" || d.Layer != errors.LayerStop {
		t.Fatalf("stop not applied: %+v", d)
	}
	// A preloaded (stale) policy snapshot passed by the caller is discarded by
	// RecheckForDelivery.
	stale := req
	stale.Stops = []Stop{}
	stale.Guardrails = []Guardrail{}
	stale.DisabledPatterns = []string{}
	stale.Grants = []GrantRule{{Resource: "node_file.read", Pattern: "/**", Effect: EffectAllow}}
	if d := Evaluate(stale); !d.Allowed {
		t.Fatalf("stale preloaded snapshot should allow: %+v", d)
	}
	if d := eng.RecheckForDelivery(ctx, stale); d.Allowed || d.Code != "NP_AUT207" {
		t.Fatalf("RecheckForDelivery must reload the stop: %+v", d)
	}
	// Releasing the stop returns to allow.
	if _, _, _, err := st.StopRelease(ctx, "stop_1", "owner", now+1); err != nil {
		t.Fatalf("StopRelease: %v", err)
	}
	if d := eng.Evaluate(ctx, req); !d.Allowed {
		t.Fatalf("released stop still denies: %+v", d)
	}

	// $suzume_ref resolution re-evaluation: a reference that resolves outside
	// the granted subtree is denied for the current state.
	if d := eng.ReEvaluateResolved(ctx, req, "/nodes/node_1/c/Users/me/../other/x.txt"); !d.Allowed {
		t.Fatalf("resolved path that cleans inside the granted subtree must stay allowed: %+v", d)
	}
	if d := eng.ReEvaluateResolved(ctx, req, "/nodes/node_1/c/../d/secret.txt"); d.Allowed || d.Layer != errors.LayerGrant {
		// Cleans to /nodes/node_1/d/secret.txt, outside the grant.
		t.Fatalf("resolved path that escapes the granted subtree must be denied: %+v", d)
	}
	if d := eng.ReEvaluateResolved(ctx, req, "/nodes/node_1/d/secret.txt"); d.Allowed || d.Layer != errors.LayerGrant {
		t.Fatalf("resolved path outside the grant must be denied: %+v", d)
	}
	// Resolving a node:// ref into another node's tree is denied.
	if d := eng.ReEvaluateResolved(ctx, req, "/nodes/node_2/c/a.txt"); d.Allowed {
		t.Fatalf("cross-node resolved path must be denied: %+v", d)
	}
	// A guardrail deny on the resolved path wins over the grant.
	if _, err := st.ConfigDocPut(ctx, "guardrails", `{"deny_paths":["/nodes/node_1/c/private/**"]}`, `"2"`, "owner", now); err != nil {
		t.Fatalf("ConfigDocPut guardrails 3: %v", err)
	}
	if d := eng.ReEvaluateResolved(ctx, req, "/nodes/node_1/c/private/key.pem"); d.Allowed || d.Layer != errors.LayerGuardrail {
		t.Fatalf("resolved path hit by deny_paths must be denied at the guardrail layer: %+v", d)
	}
}

// TestEngineSignAndDeclaredOperationState covers the node sign and declared
// operation state loaded by the engine for the node surface.
func TestEngineSignAndDeclaredOperationState(t *testing.T) {
	ctx := context.Background()
	st, clock := newAuthzStore(t)
	now := clock.Now().Unix()
	seedGrants(t, st, "ai_1", `[{"resource":"node_file.read","pattern":"/nodes/**","effect":"allow"}]`)
	eng := New(st, clock)

	// A node row created through the pairing approval path, then a sign row
	// with state forbidden.
	if err := st.PairingCreate(ctx, store.Pairing{PairingID: "pair_1", NodeCommit: "commit", NodeNonce: "nn", ServerNonce: "sn", ServerKeyID: "sk", Status: store.PairingCommitted, CreatedAt: now, ExpiresAt: now + 600, Name: "node_1"}); err != nil {
		t.Fatalf("PairingCreate: %v", err)
	}
	if ok, err := st.PairingMarkRevealed(ctx, "pair_1", "a2V5", "nn", now); err != nil || !ok {
		t.Fatalf("PairingMarkRevealed: ok=%v err=%v", ok, err)
	}
	if err := st.CreateNodeFromPairing(ctx, store.ApproveNodeParams{PairingID: "pair_1", NodeID: "node_1", Name: "node_1", KeyID: "kid_1", JKT: "jkt_1", PublicKeySPKI: []byte{0x04, 0x01}, ApprovedBy: "owner", Now: now}); err != nil {
		t.Fatalf("CreateNodeFromPairing: %v", err)
	}
	if err := st.SignSet(ctx, "node_1", "forbidden", "owner", now, 0); err != nil {
		t.Fatalf("SignSet: %v", err)
	}
	req := Request{Surface: SurfaceNode, PrincipalID: "ai_1", NodeID: "node_1", Operation: "std.fs.read", Path: "/nodes/node_1/c/a.txt", Resource: "node_file.read"}
	if d := eng.Evaluate(ctx, req); d.Allowed || d.Layer != errors.LayerSign || d.Code != "NP_AUT205" {
		t.Fatalf("sign forbidden not applied: %+v", d)
	}
	if err := st.SignClear(ctx, "node_1", now); err != nil {
		t.Fatalf("SignClear: %v", err)
	}
	// Operation not declared: CheckOperationApproval denies at the grant layer.
	req.CheckOperationApproval = true
	if d := eng.Evaluate(ctx, req); d.Allowed || d.Layer != errors.LayerGrant || d.Code != "NP_AUT205" {
		t.Fatalf("undeclared operation not denied: %+v", d)
	}
}
