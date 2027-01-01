package authz

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Effect values of a decision or a grant rule.
const (
	EffectAllow   = "allow"
	EffectDeny    = "deny"
	EffectApprove = "approve"
)

// Surfaces select the error namespace a denial is reported in.
const (
	SurfaceServer = "server" // SV_* codes (Console / API / MCP decisions)
	SurfaceNode   = "node"   // NP_* codes (SNP node operations)
)

// Approval states carried by Request.Approval.
const (
	ApprovalNone     = ""
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
)

// Guardrail kinds.
const (
	GuardrailDenyPath    = "deny_path"
	GuardrailCommandRule = "command_rule"
)

// Stop scopes (mirror stops.scope).
const (
	StopAll       = "all"
	StopPrincipal = "principal"
	StopNode      = "node"
	StopGroup     = "group"
	StopOperation = "operation"
)

// GrantRule is one entry of a principal's grants document
// ([{resource, pattern, effect: allow|deny|approve, ...}]).
type GrantRule struct {
	Resource      string `json:"resource"`
	Pattern       string `json:"pattern"`
	Effect        string `json:"effect"`
	Scope         string `json:"scope,omitempty"`
	CaseSensitive *bool  `json:"case_sensitive,omitempty"`
}

// Stop is an active emergency stop rule.
type Stop struct {
	ID        string
	Scope     string
	TargetID  string
	ExpiresAt int64
}

// Guardrail is one deny_path / command_rule rule.
type Guardrail struct {
	ID       string
	Kind     string
	Scope    string // global | principal | node ("" = global)
	TargetID string
	Pattern  string
	Enabled  bool
}

// Request is one authorization question. Zero values are safe: an empty
// request is default-denied at the grant layer.
type Request struct {
	// Surface selects SV_* or NP_* codes for denials. Default SurfaceServer.
	Surface string
	// Now is the evaluation timestamp (Unix seconds); loaded from the clock by
	// Engine.Evaluate when zero.
	Now int64

	PrincipalID     string
	PrincipalStatus string // active | disabled ("" = active)
	NodeID          string
	NodeGroupID     string

	Operation       string
	OperationStatus string // approved | pending | rejected | undeclared ("" = not applicable)
	OperationHash   string
	ApprovedHash    string
	// CheckOperationApproval enforces the manifest approval state and the
	// operation_hash == approved_hash invariant (NP_JOB502).
	CheckOperationApproval bool

	Path          string
	PathMode      string // "" | posix | native
	CaseSensitive *bool  // nil = case-sensitive (true)
	PathStyle     string // windows | posix | virtual_root

	Command string
	CWD     string
	Env     map[string]string

	Resource string
	Scope    string

	// Sign is the node sign (free | in_use | forbidden; "" = free).
	Sign string
	// Approval is the state of an approval for this request
	// ("" none | pending | approved | denied).
	Approval string

	// Policy inputs. Engine.Evaluate loads nil slices from the store; the
	// package-level Evaluate uses them as given (an empty non-nil slice means
	// "none").
	DisabledPatterns []string
	FeatureDisabled  string // non-empty: Server feature/flag disabled (SV_AUT204)
	Stops            []Stop
	Guardrails       []Guardrail
	Grants           []GrantRule

	// ResolveSymlink, when set, maps a path to its real path (following
	// symlinks). Deny-path rules are re-evaluated against the resolved path
	// before the decision is final (symlink re-evaluation hook).
	ResolveSymlink func(path string) (string, error)
}

// Decision is the outcome of Evaluate. Allowed is true only for a plain
// allow; an "approve" decision is not an error (ApprovalRequired is true and
// Err is nil).
type Decision struct {
	Allowed          bool
	Effect           string // allow | deny | approve
	Layer            string // disabled | stop | sign | guardrail | grant | approval | protocol
	Code             string
	Reason           string
	Causes           []string // every applicable denial layer, highest priority first
	ApprovalRequired bool
	Err              *errors.Error

	// NormalizedPath is the canonical path the path rules were evaluated on;
	// RealPath is the symlink-resolved path when ResolveSymlink was used.
	NormalizedPath string
	RealPath       string
}

// Evaluate is the single authorization decision for a fully-populated Request
// (no store access). Priority:
//
//	disabled / stops / signs  >  guardrails (deny_paths, command_rules)
//	  >  grants (deepest pattern first; deny > approve > allow)  >  default deny
//
// The single layer recorded for NP_AUT205 is resolved with
// errors.ResolveNPForbiddenLayer over every applicable cause, which fixes the
// order disabled -> stop -> sign -> guardrail -> grant and never uses
// "approval".
func Evaluate(req Request) Decision {
	d := Decision{Effect: EffectDeny}

	// --- path normalization & path_mode validation -----------------------
	pathKey, pathErr := normalizeRequestPath(req)
	if pathErr != nil {
		d.Layer = errors.LayerProtocol
		d.Code = pathErr.Code
		d.Reason = pathErr.Detail
		d.Causes = []string{errors.LayerProtocol}
		d.Err = pathErr
		return d
	}
	d.NormalizedPath = pathKey.path
	d.RealPath = pathKey.realPath
	pathCase := pathKey.caseSensitive

	// --- collect causes in priority order --------------------------------
	var (
		causes    []string
		topCode   string
		topReason string
		grantCode string
	)
	_ = grantCode

	// 1. disabled
	switch {
	case req.PrincipalStatus == "disabled":
		causes = append(causes, errors.LayerDisabled)
		if topCode == "" {
			topCode, topReason = "SV_AUT203", "principal is disabled"
		}
	case req.FeatureDisabled != "":
		causes = append(causes, errors.LayerDisabled)
		if topCode == "" {
			topCode, topReason = "SV_AUT204", req.FeatureDisabled
		}
	case req.Operation != "" && matchesAny(req.DisabledPatterns, req.Operation):
		causes = append(causes, errors.LayerDisabled)
		if topCode == "" {
			topCode, topReason = "NP_AUT205", "operation is disabled by the SNP disabled[] kill switch"
		}
	}

	// 2. stops
	if code, reason, ok := evalStops(req); ok {
		causes = append(causes, errors.LayerStop)
		if topCode == "" {
			topCode, topReason = code, reason
		}
	}

	// 3. signs
	if req.Sign == "forbidden" {
		causes = append(causes, errors.LayerSign)
		if topCode == "" {
			topCode, topReason = "NP_AUT205", "node sign is forbidden"
		}
	}

	// 4. guardrails (deny_paths, command_rules)
	if code, reason, ok := evalGuardrails(req, pathKey, pathCase); ok {
		causes = append(causes, errors.LayerGuardrail)
		if topCode == "" {
			topCode, topReason = code, reason
		}
	}

	// 5. grants
	grant := evalGrants(req, pathKey, pathCase)
	grantDenied := false
	switch grant.effect {
	case EffectDeny:
		grantDenied = true
	case EffectAllow, EffectApprove:
		// allow / the approval flow below
	default: // no matching rule -> default deny
		grantDenied = true
	}
	if req.CheckOperationApproval {
		if st := strings.TrimSpace(req.OperationStatus); st != "" && st != "approved" && st != store.NodeOpApproved && req.Operation != "" {
			grantDenied = true
		}
	}
	if grantDenied {
		causes = append(causes, errors.LayerGrant)
		grantCode = "SV_AUT201"
		if topCode == "" {
			topCode, topReason = grantCode, grant.denyReason(req)
		}
	}

	// --- approval / operation_hash invariants (lowest priority) ----------
	if len(causes) == 0 {
		if req.Approval == ApprovalDenied {
			layer := errors.LayerApproval
			e := errors.New("SV_APR201").WithLayer(layer).WithDetail("operation was denied by the owner")
			d.Layer, d.Code, d.Reason, d.Causes, d.Err = layer, "SV_APR201", e.Detail, []string{layer}, e
			return d
		}
		if req.CheckOperationApproval && req.Operation != "" {
			switch {
			case req.OperationStatus == "pending" || req.OperationStatus == "rejected":
				// Handled above as a grant-layer denial; unreachable when the
				// grants check already denied. Kept fail-closed.
				causes = append(causes, errors.LayerGrant)
				topCode, topReason = "NP_AUT205", "operation is not approved"
			case req.OperationStatus == "approved" && req.ApprovedHash != "" && req.OperationHash != req.ApprovedHash:
				layer := errors.LayerApproval
				e := errors.New("NP_JOB502").WithLayer(layer).WithDetail("operation_hash does not match the approved_hash of the declared manifest")
				d.Layer, d.Code, d.Reason, d.Causes, d.Err = layer, "NP_JOB502", e.Detail, []string{layer}, e
				return d
			}
		}
	}

	if len(causes) > 0 {
		layer := errors.ResolveNPForbiddenLayer(causes...)
		d.Causes = append([]string(nil), causes...)
		d.Layer = layer
		d.Reason = topReason
		d.Code = topCode
		if req.Surface == SurfaceNode && d.Code == "SV_AUT201" {
			// Grant-layer / default-deny is NP_AUT205 with layer=grant on the
			// node-protocol surface.
			d.Code = "NP_AUT205"
		}
		d.Err = buildDenial(d.Code, layer, topReason)
		return d
	}

	// --- approval flow ----------------------------------------------------
	if grant.effect == EffectApprove {
		switch req.Approval {
		case ApprovalApproved:
			d.Allowed, d.Effect, d.Layer = true, EffectAllow, ""
			return d
		default:
			d.Allowed, d.Effect, d.Layer, d.ApprovalRequired = false, EffectApprove, errors.LayerApproval, true
			d.Reason = "approval required"
			return d
		}
	}

	d.Allowed, d.Effect = true, EffectAllow
	return d
}

// buildDenial builds the typed error of a denial with the single resolved
// NP_AUT205 layer and the catalog layer of every specific code.
func buildDenial(code, layer, reason string) *errors.Error {
	if code == "" {
		code = "SV_AUT201"
	}
	switch code {
	case "NP_AUT205":
		return errors.New("NP_AUT205").WithLayer(layer).WithDetail(reason)
	case "NP_AUT207":
		return errors.New("NP_AUT207").WithLayer(errors.LayerStop).WithDetail(reason)
	case "SV_AUT203", "SV_AUT204":
		return errors.New(code).WithLayer(errors.LayerDisabled).WithDetail(reason)
	case "SV_GRD201", "SV_GRD202":
		return errors.New(code).WithLayer(errors.LayerGuardrail).WithDetail(reason)
	case "SV_GRD203":
		return errors.New(code).WithLayer(errors.LayerStop).WithDetail(reason)
	case "SV_AUT201":
		return errors.New(code).WithLayer(errors.LayerGrant).WithDetail(reason)
	}
	e := errors.New(code).WithDetail(reason)
	if layer != "" {
		e = e.WithLayer(layer)
	}
	return e
}

func evalStops(req Request) (code, reason string, ok bool) {
	nodeWide, opStop, principalStop := false, false, false
	for _, st := range req.Stops {
		if st.ExpiresAt != 0 && req.Now != 0 && st.ExpiresAt <= req.Now {
			continue
		}
		switch st.Scope {
		case StopAll:
			nodeWide = true
		case StopNode:
			if st.TargetID != "" && req.NodeID != "" && st.TargetID == req.NodeID {
				nodeWide = true
			}
		case StopGroup:
			if st.TargetID != "" && req.NodeGroupID != "" && st.TargetID == req.NodeGroupID {
				nodeWide = true
			}
		case StopPrincipal:
			if st.TargetID != "" && req.PrincipalID != "" && st.TargetID == req.PrincipalID {
				principalStop = true
			}
		case StopOperation:
			if st.TargetID == "" || req.Operation == "" {
				continue
			}
			if st.TargetID == "*" || MatchString(st.TargetID, req.Operation) ||
				(req.NodeID != "" && st.TargetID == req.NodeID+":"+req.Operation) {
				opStop = true
			}
		}
	}
	switch {
	case nodeWide:
		// A stop covering the whole node wins over operation-level stops:
		// NP_AUT207 NODE_STOPPED (layer stop), never NP_AUT205.
		return "NP_AUT207", "node is stopped by an emergency stop rule", true
	case principalStop:
		return "SV_GRD203", "principal is stopped by an emergency stop rule", true
	case opStop:
		if req.Surface == SurfaceNode {
			return "NP_AUT205", "operation is stopped by an emergency stop rule", true
		}
		return "SV_GRD203", "operation is stopped by an emergency stop rule", true
	}
	return "", "", false
}

func evalGuardrails(req Request, pathKey pathKey, pathCase bool) (code, reason string, ok bool) {
	for _, g := range req.Guardrails {
		if !g.Enabled {
			continue
		}
		switch g.Scope {
		case "", "global":
		case "principal":
			if g.TargetID == "" || g.TargetID != req.PrincipalID {
				continue
			}
		case "node":
			if g.TargetID == "" || g.TargetID != req.NodeID {
				continue
			}
		default:
			continue
		}
		switch g.Kind {
		case GuardrailDenyPath:
			if pathKey.path == "" {
				continue
			}
			if MatchPath(g.Pattern, pathKey.path, pathCase) ||
				(pathKey.realPath != "" && MatchPath(g.Pattern, pathKey.realPath, pathCase)) {
				return guardrailCode(req.Surface, "SV_GRD201"), "path is blocked by guardrails.deny_paths", true
			}
		case GuardrailCommandRule:
			if req.Command == "" {
				continue
			}
			if MatchString(g.Pattern, req.Command) {
				return guardrailCode(req.Surface, "SV_GRD202"), "command is blocked by guardrails.command_rules", true
			}
		}
	}
	return "", "", false
}

func guardrailCode(surface, svCode string) string {
	if surface == SurfaceNode {
		return "NP_AUT205"
	}
	return svCode
}

// pathKey is the normalized path of the request and, when a symlink resolver
// is attached, its resolved real path.
type pathKey struct {
	path          string
	realPath      string
	caseSensitive bool
}

func normalizeRequestPath(req Request) (pathKey, *errors.Error) {
	mode := req.PathMode
	if mode == "" {
		mode = PathModePOSIX
	}
	if mode != PathModePOSIX && mode != PathModeNative {
		return pathKey{}, errors.New("SV_FIL102").WithDetail("path_mode must be posix or native")
	}
	if mode == PathModeNative && strings.TrimSpace(req.NodeID) == "" {
		// path_mode native names paths in a Node's own filesystem: the
		// node_id is required to scope the decision (SV_FIL102).
		return pathKey{}, errors.New("SV_FIL102").WithDetail("path_mode native requires node_id")
	}
	cs := true
	if req.CaseSensitive != nil {
		cs = *req.CaseSensitive
	}
	if req.Path == "" {
		return pathKey{caseSensitive: cs}, nil
	}
	norm, perr := NormalizePath(req.Path, mode, cs, req.PathStyle)
	if perr != nil {
		return pathKey{}, perr
	}
	pk := pathKey{path: norm, caseSensitive: cs}
	if req.ResolveSymlink != nil {
		real, rerr := req.ResolveSymlink(norm)
		if rerr != nil {
			return pathKey{}, errors.New("SV_FIL101").WithDetail("symlink resolution failed")
		}
		if real != "" && real != norm {
			rn, nerr := NormalizePath(real, mode, cs, req.PathStyle)
			if nerr != nil {
				return pathKey{}, nerr
			}
			pk.realPath = rn
		}
	}
	return pk, nil
}

// ---------------------------------------------------------------- grants

type grantOutcome struct {
	effect string // allow | deny | approve | "" (no matching rule)
	rule   *GrantRule
	reason string
}

func (g grantOutcome) denyReason(req Request) string {
	switch {
	case g.reason != "":
		return g.reason
	case req.Resource == "" && req.Operation == "" && req.Path == "" && req.Command == "":
		return "no grant rule matches (default deny)"
	}
	return "no grant rule allows this request (default deny)"
}

// evalGrants resolves the grants of the principal:
//   - only rules whose resource matches (exact or "*") and whose pattern
//     matches the request subject (resource-dependent) and whose scope matches
//     are candidates;
//   - the deepest (most specific) matching rule wins;
//   - at equal depth: deny > approve > allow.
//
// No matching rule is default deny (effect "").
func evalGrants(req Request, pathKey pathKey, pathCase bool) grantOutcome {
	if req.Resource == "" && req.Operation == "" && req.Path == "" && req.Command == "" && req.Scope == "" {
		return grantOutcome{effect: ""}
	}
	type matched struct {
		rule  GrantRule
		depth int
	}
	var best []matched
	for _, r := range req.Grants {
		if r.Effect != EffectAllow && r.Effect != EffectDeny && r.Effect != EffectApprove {
			continue
		}
		if r.Resource != "*" && r.Resource != "" && !resourceMatches(r.Resource, req.Resource) {
			continue
		}
		if r.Scope != "" && !scopeMatches(r.Scope, req.Scope) {
			continue
		}
		subject, isPath := grantSubject(req, pathKey, r.Resource)
		if r.Pattern != "" && r.Pattern != "*" {
			cs := pathCase
			if r.CaseSensitive != nil {
				cs = *r.CaseSensitive
			}
			var ok bool
			if isPath {
				pat := r.Pattern
				if !cs {
					pat = strings.ToLower(pat)
				}
				ok = MatchPath(pat, subject, cs)
			} else {
				ok = MatchString(r.Pattern, subject)
			}
			if !ok {
				continue
			}
		}
		best = append(best, matched{rule: r, depth: patternDepth(r.Pattern)})
	}
	if len(best) == 0 {
		return grantOutcome{effect: ""}
	}
	// Deepest first, then deny > approve > allow.
	rank := map[string]int{EffectDeny: 3, EffectApprove: 2, EffectAllow: 1}
	bestRule := best[0]
	for _, m := range best[1:] {
		switch {
		case m.depth > bestRule.depth:
			bestRule = m
		case m.depth == bestRule.depth && rank[m.rule.Effect] > rank[bestRule.rule.Effect]:
			bestRule = m
		}
	}
	out := grantOutcome{effect: bestRule.rule.Effect, reason: bestRule.rule.Pattern}
	r := bestRule.rule
	out.rule = &r
	return out
}

// patternDepth is the specificity of a grant pattern: literal segments count
// twice, wildcard segments once, so /etc/ssh/** is deeper than /etc/** and
// /etc/** is deeper than /etc/* is deeper than *.
func patternDepth(pattern string) int {
	if pattern == "" || pattern == "*" || pattern == "**" {
		return 0
	}
	depth := 0
	for _, seg := range splitNonEmpty(pattern) {
		switch {
		case seg == "**":
			depth++
		case strings.ContainsAny(seg, "*?"):
			depth += 2
		default:
			depth += 3
		}
	}
	return depth
}

// resourceMatches matches a rule resource against the requested resource:
// exact match, or the rule resource is a trailing-"*" glob.
func resourceMatches(ruleResource, requested string) bool {
	if ruleResource == requested {
		return true
	}
	if strings.HasSuffix(ruleResource, "*") {
		return strings.HasPrefix(requested, strings.TrimSuffix(ruleResource, "*"))
	}
	return false
}

func scopeMatches(ruleScope, requested string) bool {
	if ruleScope == requested {
		return true
	}
	for _, s := range strings.Fields(requested) {
		if s == ruleScope {
			return true
		}
	}
	return false
}

// grantSubject returns the value a grant pattern is matched against and
// whether that value is a path (matched segment-wise with descendant
// semantics).
func grantSubject(req Request, pathKey pathKey, ruleResource string) (string, bool) {
	res := ruleResource
	if res == "" {
		res = req.Resource
	}
	switch {
	case strings.HasPrefix(res, "server_file"), strings.HasPrefix(res, "node_file"), res == "path", strings.HasSuffix(res, ".path"):
		s := pathKey.path
		if pathKey.realPath != "" {
			s = pathKey.realPath
		}
		return s, true
	case strings.HasPrefix(res, "command"):
		return req.Command, false
	case strings.HasPrefix(res, "node"), res == "operation", strings.HasSuffix(res, ".operation"):
		if req.Operation != "" {
			return req.Operation, false
		}
		return req.Resource, false
	}
	switch {
	case req.Operation != "":
		return req.Operation, false
	case req.Path != "":
		s := pathKey.path
		if pathKey.realPath != "" {
			s = pathKey.realPath
		}
		return s, true
	case req.Command != "":
		return req.Command, false
	}
	return req.Scope, false
}

func matchesAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if p == "" {
			continue
		}
		if p == s || MatchString(p, s) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- audit helpers

// Summary renders a short non-secret description of the decision for audit
// details and logs.
func (d Decision) Summary() string {
	if d.Allowed {
		return "allow"
	}
	if d.ApprovalRequired {
		return "approval_required"
	}
	if d.Layer != "" {
		return "deny:" + d.Layer + ":" + d.Code
	}
	return "deny:" + d.Code
}

// ---------------------------------------------------------------- engine

// Engine is the single authorization engine wired to the store. It loads the
// kill switch, stops, guardrails and grants of a request and delegates the
// decision to Evaluate.
type Engine struct {
	st    *store.Store
	clock platform.Clock
}

// New builds an Engine over st. A nil clock uses platform.RealClock.
func New(st *store.Store, clock platform.Clock) *Engine {
	if clock == nil {
		clock = platform.RealClock{}
	}
	return &Engine{st: st, clock: clock}
}

// Evaluate loads the policy inputs of req that the caller left nil and runs
// the single decision Evaluate.
func (e *Engine) Evaluate(ctx context.Context, req Request) Decision {
	if req.Now == 0 {
		req.Now = e.clock.Now().Unix()
	}
	e.enrich(ctx, &req)
	return Evaluate(req)
}

// RecheckForDelivery is the delivery-time re-evaluation API: it discards any
// preloaded policy inputs and reloads the kill switch, stops, guardrails,
// grants, node sign and declared operation state from the store before
// evaluating (plan §1.5 #4: re-evaluate immediately before delivery).
func (e *Engine) RecheckForDelivery(ctx context.Context, req Request) Decision {
	req.DisabledPatterns = nil
	req.Stops = nil
	req.Guardrails = nil
	req.Grants = nil
	req.Sign = ""
	req.NodeGroupID = ""
	req.OperationStatus = ""
	req.OperationHash = ""
	req.ApprovedHash = ""
	req.Now = e.clock.Now().Unix()
	e.enrich(ctx, &req)
	return Evaluate(req)
}

// ReEvaluateResolved re-evaluates a request whose path came from resolving a
// $suzume_ref to refPath: the referenced path is substituted and every rule
// (stops, guardrails, grants) is evaluated again from scratch for the current
// state (spec-oauth-and-files: "$suzume_ref 解決時に呼び出し元の grants /
// guardrails / stops を再評価").
func (e *Engine) ReEvaluateResolved(ctx context.Context, orig Request, refPath string) Decision {
	r := orig
	r.Path = refPath
	if r.PathMode == "" {
		r.PathMode = PathModePOSIX
	}
	r.ResolveSymlink = nil
	return e.Evaluate(ctx, r)
}

// enrich fills the store-backed inputs of req.
func (e *Engine) enrich(ctx context.Context, req *Request) {
	if req.Surface == "" {
		req.Surface = SurfaceServer
	}
	if e == nil || e.st == nil {
		if req.DisabledPatterns == nil {
			req.DisabledPatterns = []string{}
		}
		if req.Stops == nil {
			req.Stops = []Stop{}
		}
		if req.Guardrails == nil {
			req.Guardrails = []Guardrail{}
		}
		if req.Grants == nil {
			req.Grants = []GrantRule{}
		}
		return
	}
	if req.DisabledPatterns == nil {
		if list, err := e.st.SNPKillSwitchList(ctx); err == nil && list != nil {
			req.DisabledPatterns = list
		} else if list == nil {
			req.DisabledPatterns = []string{}
		} else {
			req.DisabledPatterns = []string{}
		}
	}
	if req.Stops == nil {
		stops := []Stop{}
		if rows, err := e.st.StopsActive(ctx, req.Now); err == nil {
			for _, s := range rows {
				var exp int64
				if s.ExpiresAt != 0 {
					exp = s.ExpiresAt
				}
				stops = append(stops, Stop{ID: s.ID, Scope: s.Scope, TargetID: s.TargetID, ExpiresAt: exp})
			}
		}
		req.Stops = stops
	}
	if req.Guardrails == nil {
		req.Guardrails = e.loadGuardrails(ctx)
	}
	if req.Grants == nil {
		req.Grants = e.loadGrants(ctx, req.PrincipalID)
	}
	// Node face: fill the sign, group and declared-operation state.
	if req.NodeID != "" {
		if req.NodeGroupID == "" || req.Sign == "" {
			if n, err := e.st.NodeGet(ctx, req.NodeID); err == nil {
				if req.NodeGroupID == "" {
					req.NodeGroupID = n.GroupID
				}
			}
		}
		if req.Sign == "" {
			req.Sign = store.SignFree
			if sg, err := e.st.SignGet(ctx, req.NodeID); err == nil {
				req.Sign = sg.State
			}
		}
		if req.CheckOperationApproval && req.Operation != "" && req.OperationStatus == "" {
			op, err := e.st.NodeOperationGet(ctx, req.NodeID, req.Operation)
			if err != nil {
				req.OperationStatus = "undeclared"
			} else {
				req.OperationStatus = op.ApprovalStatus
				if req.OperationHash == "" {
					req.OperationHash = op.OperationHash
				}
				if req.ApprovedHash == "" {
					req.ApprovedHash = op.ApprovedHash
				}
			}
		}
	}
}

// loadGuardrails returns the enabled rules of the guardrails table plus the
// doc-level deny_paths / command_rules of the "guardrails" config document.
func (e *Engine) loadGuardrails(ctx context.Context) []Guardrail {
	out := []Guardrail{}
	if rows, err := e.st.GuardrailList(ctx); err == nil {
		for _, g := range rows {
			if !g.Enabled {
				continue
			}
			out = append(out, Guardrail{ID: g.ID, Kind: g.Kind, Scope: g.Scope, TargetID: g.TargetID, Pattern: g.Pattern, Enabled: true})
		}
	}
	doc, err := e.st.ConfigDocGet(ctx, "guardrails")
	if err != nil || strings.TrimSpace(doc.BodyJSON) == "" {
		return out
	}
	var body struct {
		DenyPaths    []json.RawMessage `json:"deny_paths"`
		CommandRules []json.RawMessage `json:"command_rules"`
	}
	if jerr := json.Unmarshal([]byte(doc.BodyJSON), &body); jerr != nil {
		return out
	}
	add := func(kind string, entries []json.RawMessage) {
		for _, raw := range entries {
			var s string
			if jerr := json.Unmarshal(raw, &s); jerr == nil && s != "" {
				out = append(out, Guardrail{Kind: kind, Scope: "global", Pattern: s, Enabled: true})
				continue
			}
			var obj struct {
				Pattern string `json:"pattern"`
			}
			if jerr := json.Unmarshal(raw, &obj); jerr == nil && obj.Pattern != "" {
				out = append(out, Guardrail{Kind: kind, Scope: "global", Pattern: obj.Pattern, Enabled: true})
			}
		}
	}
	add(GuardrailDenyPath, body.DenyPaths)
	add(GuardrailCommandRule, body.CommandRules)
	return out
}

func (e *Engine) loadGrants(ctx context.Context, principalID string) []GrantRule {
	out := []GrantRule{}
	if principalID == "" {
		return out
	}
	g, err := e.st.GetPrincipalGrants(ctx, principalID)
	if err != nil || strings.TrimSpace(g.RulesJSON) == "" {
		return out
	}
	var rules []GrantRule
	if jerr := json.Unmarshal([]byte(g.RulesJSON), &rules); jerr != nil {
		return out
	}
	return append(out, rules...)
}
