package core

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/guardrails"
	"github.com/SuzumeMCP/server/internal/guides"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// PR-11 Console administration use cases: stops, guardrails, settings,
// features, mcp aliases, approvals, guides, node groups, pairings, node
// requests, nodes, manifests and signs. Every function here is transport
// independent and records the audit action once on success.

func notWired(what string) *errors.Error {
	return errors.New("CO_CFG101").WithDetail(what + " is not wired")
}

func invalidParam(detail string) *errors.Error { return errors.New("SV_REQ102").WithDetail(detail) }

// ---------------------------------------------------------------- stops

// StopInput is the POST /console/v0/stops body.
type StopInput struct {
	Scope     string `json:"scope"`
	TargetID  string `json:"target_id,omitempty"`
	Reason    string `json:"reason,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

// StopView is the stops JSON document.
type StopView struct {
	ID         string `json:"id"`
	Scope      string `json:"scope"`
	TargetID   string `json:"target_id,omitempty"`
	Reason     string `json:"reason,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	CreatedBy  string `json:"created_by"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	ReleasedAt int64  `json:"released_at,omitempty"`
	ReleasedBy string `json:"released_by,omitempty"`
	Active     bool   `json:"active"`
}

func stopView(s store.Stop, now int64) StopView {
	return StopView{
		ID: s.ID, Scope: s.Scope, TargetID: s.TargetID, Reason: s.Reason, CreatedAt: s.CreatedAt, CreatedBy: s.CreatedBy,
		ExpiresAt: s.ExpiresAt, ReleasedAt: s.ReleasedAt, ReleasedBy: s.ReleasedBy,
		Active: s.ReleasedAt == 0 && (s.ExpiresAt == 0 || s.ExpiresAt > now),
	}
}

// ListStops returns the emergency stops. includeInactive adds released and
// expired rows.
func (a *App) ListStops(ctx context.Context, includeInactive bool) ([]StopView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	now := a.clock.Now().Unix()
	rows, err := a.st.StopList(ctx, now, includeInactive)
	if err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("stop listing failed")
	}
	out := make([]StopView, 0, len(rows))
	for _, s := range rows {
		out = append(out, stopView(s, now))
	}
	return out, nil
}

// CreateStop adds an emergency stop rule.
func (a *App) CreateStop(ctx context.Context, actor Actor, in StopInput) (*StopView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	now := a.clock.Now().Unix()
	scope := strings.TrimSpace(in.Scope)
	target := strings.TrimSpace(in.TargetID)
	switch scope {
	case store.StopScopeAll:
		target = ""
	case store.StopScopePrincipal, store.StopScopeNode, store.StopScopeGroup:
		if target == "" || len(target) > 128 {
			return nil, invalidParam("target_id is required for this stop scope")
		}
	case store.StopScopeOperation:
		if target == "" || len(target) > 256 {
			return nil, invalidParam("target_id (operation name or node_id:operation) is required for the operation scope")
		}
	default:
		return nil, invalidParam("scope must be all, principal, node, group or operation")
	}
	if len(in.Reason) > 500 {
		return nil, invalidParam("reason is too long")
	}
	if in.ExpiresAt != 0 && in.ExpiresAt <= now {
		return nil, invalidParam("expires_at must be in the future")
	}
	id, gerr := a.gen.New(platform.PrefixStop)
	if gerr != nil {
		return nil, errors.New("SV_SYS902").WithDetail("stop id generation failed")
	}
	st := store.Stop{ID: id, Scope: scope, TargetID: target, Reason: in.Reason, CreatedAt: now, CreatedBy: actor.ID, ExpiresAt: in.ExpiresAt}
	if err := a.st.StopCreate(ctx, st); err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("stop creation failed")
	}
	a.recordAudit(ctx, actor, audit.ActionStopCreated, "stop", id, audit.OutcomeSuccess, map[string]any{
		"scope": scope, "target_id": target, "expires_at": in.ExpiresAt,
	})
	v := stopView(st, now)
	return &v, nil
}

// ReleaseStop releases an emergency stop (the single-use reauth scope
// stops.release is enforced by the caller).
func (a *App) ReleaseStop(ctx context.Context, actor Actor, id string) (*StopView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	now := a.clock.Now().Unix()
	st, found, released, err := a.st.StopRelease(ctx, id, actor.ID, now)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("stop does not exist")
		}
		return nil, errors.New("SV_SYS902").WithDetail("stop release failed")
	}
	if !found {
		return nil, errors.New("CO_RES301").WithDetail("stop does not exist")
	}
	if released {
		a.recordAudit(ctx, actor, audit.ActionStopReleased, "stop", st.ID, audit.OutcomeSuccess, map[string]any{"scope": st.Scope})
	}
	v := stopView(st, now)
	return &v, nil
}

// ---------------------------------------------------------------- guardrails / settings / features / aliases

func (a *App) requireGuardrails() *errors.Error {
	if a.guardrails == nil {
		return notWired("guardrails service")
	}
	return nil
}

// GetGuardrails returns the guardrails document and rules.
func (a *App) GetGuardrails(ctx context.Context) (*guardrails.GuardrailsView, *errors.Error) {
	if e := a.requireGuardrails(); e != nil {
		return nil, e
	}
	return a.guardrails.GetGuardrails(ctx)
}

// PutGuardrails replaces the guardrails document (If-Match required).
func (a *App) PutGuardrails(ctx context.Context, actor Actor, ifMatch string, body []byte) (*guardrails.GuardrailsView, *errors.Error) {
	if e := a.requireGuardrails(); e != nil {
		return nil, e
	}
	v, e := a.guardrails.PutGuardrails(ctx, ifMatch, body, actor.ID)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionGuardrailsUpdated, "config_doc", guardrails.DocGuardrails, audit.OutcomeSuccess, map[string]any{
		"version": v.Version, "etag": v.ETag, "deny_paths": len(v.DenyPaths), "command_rules": len(v.CommandRules),
	})
	return v, nil
}

// CreateGuardrailRule adds one guardrails table rule.
func (a *App) CreateGuardrailRule(ctx context.Context, actor Actor, in guardrails.RuleInput) (*guardrails.Rule, *errors.Error) {
	if e := a.requireGuardrails(); e != nil {
		return nil, e
	}
	r, e := a.guardrails.CreateRule(ctx, in)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionGuardrailRuleCreated, "guardrail", r.ID, audit.OutcomeSuccess, map[string]any{"kind": r.Kind, "scope": r.Scope})
	return r, nil
}

// UpdateGuardrailRule replaces one guardrails table rule.
func (a *App) UpdateGuardrailRule(ctx context.Context, actor Actor, id string, in guardrails.RuleInput) (*guardrails.Rule, *errors.Error) {
	if e := a.requireGuardrails(); e != nil {
		return nil, e
	}
	r, e := a.guardrails.UpdateRule(ctx, id, in)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionGuardrailRuleUpdated, "guardrail", r.ID, audit.OutcomeSuccess, map[string]any{"kind": r.Kind, "scope": r.Scope})
	return r, nil
}

// DeleteGuardrailRule removes one guardrails table rule.
func (a *App) DeleteGuardrailRule(ctx context.Context, actor Actor, id string) *errors.Error {
	if e := a.requireGuardrails(); e != nil {
		return e
	}
	if e := a.guardrails.DeleteRule(ctx, id); e != nil {
		return e
	}
	a.recordAudit(ctx, actor, audit.ActionGuardrailRuleDeleted, "guardrail", id, audit.OutcomeSuccess, nil)
	return nil
}

// GetSettings returns the settings document.
func (a *App) GetSettings(ctx context.Context) (*guardrails.SettingsView, *errors.Error) {
	if e := a.requireGuardrails(); e != nil {
		return nil, e
	}
	return a.guardrails.GetSettings(ctx)
}

// PutSettings replaces the settings document (If-Match required).
func (a *App) PutSettings(ctx context.Context, actor Actor, ifMatch string, body []byte) (*guardrails.SettingsView, *errors.Error) {
	if e := a.requireGuardrails(); e != nil {
		return nil, e
	}
	v, e := a.guardrails.PutSettings(ctx, ifMatch, body, actor.ID)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionSettingsUpdated, "config_doc", guardrails.DocSettings, audit.OutcomeSuccess, map[string]any{
		"version": v.Version, "etag": v.ETag,
	})
	return v, nil
}

// GetFeatures returns the features document.
func (a *App) GetFeatures(ctx context.Context) (*guardrails.FeaturesView, *errors.Error) {
	if e := a.requireGuardrails(); e != nil {
		return nil, e
	}
	return a.guardrails.GetFeatures(ctx)
}

// PutFeatures replaces the features document. When the document changed the
// protocol_reload flag is raised on every active node so the next heartbeat
// answers protocol_reload: true (spec: features change).
func (a *App) PutFeatures(ctx context.Context, actor Actor, ifMatch string, body []byte) (*guardrails.FeaturesView, *errors.Error) {
	if e := a.requireGuardrails(); e != nil {
		return nil, e
	}
	aiBefore := false
	if prev, pe := a.guardrails.GetFeatures(ctx); pe == nil && prev != nil {
		aiBefore = prev.Features.MCP.AIToolsEnabled
	}
	v, changed, e := a.guardrails.PutFeatures(ctx, ifMatch, body, actor.ID)
	if e != nil {
		return nil, e
	}
	if changed {
		if a.st != nil {
			if err := a.st.NodesSetReloadFlags(ctx, false, true); err != nil {
				return nil, errors.New("SV_SYS902").WithDetail("protocol_reload flag update failed")
			}
		}
	}
	a.recordAudit(ctx, actor, audit.ActionFeaturesUpdated, "config_doc", guardrails.DocFeatures, audit.OutcomeSuccess, map[string]any{
		"version": v.Version, "etag": v.ETag, "changed": changed, "protocol_reload": changed,
	})
	// PR-16: enabling or disabling the optional ai_* MCP tools is audited as
	// its own action in addition to the features document update.
	if v != nil && v.Features.MCP.AIToolsEnabled != aiBefore {
		a.recordAudit(ctx, actor, audit.ActionMCPToolsAiUpdated, "config_doc", guardrails.DocFeatures, audit.OutcomeSuccess, map[string]any{
			"ai_tools_enabled": v.Features.MCP.AIToolsEnabled,
		})
	}
	return v, nil
}

// GetMCPAliases returns the alias document.
func (a *App) GetMCPAliases(ctx context.Context) (*guardrails.MCPAliasesView, *errors.Error) {
	if e := a.requireGuardrails(); e != nil {
		return nil, e
	}
	return a.guardrails.GetMCPAliases(ctx)
}

// CreateMCPAlias adds one x.* alias.
func (a *App) CreateMCPAlias(ctx context.Context, actor Actor, in guardrails.MCPAliasInput) (*guardrails.MCPAlias, *errors.Error) {
	if e := a.requireGuardrails(); e != nil {
		return nil, e
	}
	al, e := a.guardrails.CreateMCPAlias(ctx, in, actor.ID)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionMCPAliasCreated, "mcp_alias", al.ID, audit.OutcomeSuccess, map[string]any{"alias": al.Alias, "operation": al.Operation})
	return al, nil
}

// DeleteMCPAlias removes one alias.
func (a *App) DeleteMCPAlias(ctx context.Context, actor Actor, id string) *errors.Error {
	if e := a.requireGuardrails(); e != nil {
		return e
	}
	if e := a.guardrails.DeleteMCPAlias(ctx, id, actor.ID); e != nil {
		return e
	}
	a.recordAudit(ctx, actor, audit.ActionMCPAliasDeleted, "mcp_alias", id, audit.OutcomeSuccess, nil)
	return nil
}

// ---------------------------------------------------------------- approvals

// ApprovalView is the approvals JSON document.
type ApprovalView struct {
	ID             string          `json:"id"`
	PrincipalID    string          `json:"principal_id"`
	Kind           string          `json:"kind"`
	NodeID         string          `json:"node_id,omitempty"`
	Operation      string          `json:"operation,omitempty"`
	Request        json.RawMessage `json:"request,omitempty"`
	RequestHash    string          `json:"request_hash"`
	Status         string          `json:"status"`
	CreatedAt      int64           `json:"created_at"`
	ExpiresAt      int64           `json:"expires_at"`
	DecidedAt      int64           `json:"decided_at,omitempty"`
	DecidedBy      string          `json:"decided_by,omitempty"`
	DecisionReason string          `json:"decision_reason,omitempty"`
	ConsumedAt     int64           `json:"consumed_at,omitempty"`
}

func approvalView(r store.Approval, now int64) ApprovalView {
	v := ApprovalView{
		ID: r.ID, PrincipalID: r.PrincipalID, Kind: r.Kind, NodeID: r.NodeID, Operation: r.Operation, RequestHash: r.RequestHash,
		Status: r.Status, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, DecidedAt: r.DecidedAt, DecidedBy: r.DecidedBy,
		DecisionReason: r.DecisionReason, ConsumedAt: r.ConsumedAt,
	}
	if strings.TrimSpace(r.RequestJSON) != "" && json.Valid([]byte(r.RequestJSON)) {
		v.Request = json.RawMessage(r.RequestJSON)
	}
	if v.Status == store.ApprovalPending && r.ExpiresAt <= now {
		v.Status = store.ApprovalExpired
	}
	return v
}

// ListApprovals returns approvals newest first; status "" lists every status.
func (a *App) ListApprovals(ctx context.Context, status string) ([]ApprovalView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	now := a.clock.Now().Unix()
	_, _ = a.expireDueApprovals(ctx, now)
	rows, err := a.st.ApprovalList(ctx, status, 0)
	if err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("approval listing failed")
	}
	out := make([]ApprovalView, 0, len(rows))
	for _, r := range rows {
		out = append(out, approvalView(r, now))
	}
	return out, nil
}

// GetApproval returns one approval (with the request hash).
func (a *App) GetApproval(ctx context.Context, id string) (*ApprovalView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	r, err := a.st.ApprovalGet(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("SV_APR301").WithDetail("approval does not exist")
		}
		return nil, errors.New("SV_SYS902").WithDetail("approval lookup failed")
	}
	v := approvalView(r, a.clock.Now().Unix())
	return &v, nil
}

// DecideApproval approves or denies a pending approval. A decided approval is
// 409 SV_APR401; an expired one is 410 SV_APR302.
//
// PR-E3: the pending -> approved/denied/expired status change and the
// approval.resolved event are written in the same DomainTx. An approval that
// is already decided or already expired changes no row and publishes nothing.
func (a *App) DecideApproval(ctx context.Context, actor Actor, id string, approve bool, reason string) (*ApprovalView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	if len(reason) > 1000 {
		return nil, invalidParam("reason is too long")
	}
	now := a.clock.Now().Unix()
	status := store.ApprovalDenied
	if approve {
		status = store.ApprovalApproved
	}
	actorType := actor.Type
	if actorType == "" {
		actorType = "owner"
	}
	var (
		row     store.Approval
		decided bool
		missing bool
	)
	err := a.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		cur, found, gerr := tx.ApprovalGetTx(ctx, id)
		if gerr != nil {
			return gerr
		}
		if !found {
			missing = true
			return nil
		}
		row = cur
		if cur.Status != store.ApprovalPending {
			return nil
		}
		if cur.ExpiresAt <= now {
			// Pending but past expires_at: record the expiry and publish it
			// once, then answer 410 SV_APR302 below.
			n, uerr := tx.ApprovalMarkExpired(ctx, id, now)
			if uerr != nil {
				return uerr
			}
			if n == 0 {
				return nil
			}
			row.Status = store.ApprovalExpired
			return a.publishApprovalResolved(ctx, tx, cur, store.ApprovalExpired, "system", "")
		}
		n, uerr := tx.ApprovalMarkDecided(ctx, id, status, actor.ID, reason, now)
		if uerr != nil {
			return uerr
		}
		if n == 0 {
			return nil
		}
		decided = true
		row.Status, row.DecidedAt, row.DecidedBy, row.DecisionReason = status, now, actor.ID, reason
		return a.publishApprovalResolved(ctx, tx, cur, status, actorType, actor.ID)
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, errors.New("SV_SYS902").WithDetail("approval decision failed")
	}
	if missing {
		return nil, errors.New("SV_APR301").WithDetail("approval does not exist")
	}
	if !decided {
		if row.Status == store.ApprovalExpired {
			return nil, errors.New("SV_APR302").WithDetail("approval has expired")
		}
		return nil, errors.New("SV_APR401").WithDetail("approval has already been decided")
	}
	// PR-12: a denied approval cancels the job bound to it immediately; an
	// approval leaves the job queued for the delivery-time re-evaluation.
	if a.jobs != nil {
		a.jobs.ApprovalDecided(ctx, row.ID, approve)
	}
	a.recordAudit(ctx, actor, audit.ActionApprovalDecided, "approval", row.ID, audit.OutcomeSuccess, map[string]any{
		"decision": row.Status, "principal_id": row.PrincipalID, "kind": row.Kind, "reason": reason,
	})
	v := approvalView(row, now)
	return &v, nil
}

// ---------------------------------------------------------------- guides

func (a *App) requireGuides() *errors.Error {
	if a.guides == nil {
		return notWired("guides service")
	}
	return nil
}

// ListGuides returns every guide for the Console.
func (a *App) ListGuides(ctx context.Context) ([]guides.GuideView, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	return a.guides.List(ctx)
}

// GetGuide returns one guide.
func (a *App) GetGuide(ctx context.Context, id string) (*guides.GuideView, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	return a.guides.Get(ctx, id)
}

// CreateGuide adds a guide.
func (a *App) CreateGuide(ctx context.Context, actor Actor, in guides.GuideInput) (*guides.GuideView, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	v, e := a.guides.Create(ctx, in)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionGuideCreated, "guide", v.ID, audit.OutcomeSuccess, map[string]any{"title": v.Title})
	return v, nil
}

// UpdateGuide updates a guide.
func (a *App) UpdateGuide(ctx context.Context, actor Actor, id string, in guides.GuideInput) (*guides.GuideView, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	v, e := a.guides.Update(ctx, id, in)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionGuideUpdated, "guide", v.ID, audit.OutcomeSuccess, map[string]any{"title": v.Title})
	return v, nil
}

// DeleteGuide removes a guide.
func (a *App) DeleteGuide(ctx context.Context, actor Actor, id string) *errors.Error {
	if e := a.requireGuides(); e != nil {
		return e
	}
	if e := a.guides.Delete(ctx, id); e != nil {
		return e
	}
	a.recordAudit(ctx, actor, audit.ActionGuideDeleted, "guide", id, audit.OutcomeSuccess, nil)
	return nil
}

// ListGuideProposals returns guide proposals (static priority: the route
// /guides/proposals is registered as a literal, ahead of /guides/{id}).
func (a *App) ListGuideProposals(ctx context.Context, status string) ([]guides.ProposalView, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	return a.guides.ListProposals(ctx, status)
}

// GetGuideProposal returns one proposal.
func (a *App) GetGuideProposal(ctx context.Context, id string) (*guides.ProposalView, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	return a.guides.GetProposal(ctx, id)
}

// CreateGuideProposal stores a pending proposal proposed by actor.
func (a *App) CreateGuideProposal(ctx context.Context, actor Actor, in guides.ProposalInput) (*guides.ProposalView, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	v, e := a.guides.CreateProposal(ctx, actor.ID, in)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionGuideProposalCreated, "guide_proposal", v.ID, audit.OutcomeSuccess, map[string]any{"guide_id": v.GuideID})
	return v, nil
}

// DecideGuideProposal accepts or rejects a proposal.
func (a *App) DecideGuideProposal(ctx context.Context, actor Actor, id string, accept bool) (*guides.ProposalView, *errors.Error) {
	if e := a.requireGuides(); e != nil {
		return nil, e
	}
	v, e := a.guides.DecideProposal(ctx, id, accept, actor.ID)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionGuideProposalDecided, "guide_proposal", v.ID, audit.OutcomeSuccess, map[string]any{"status": v.Status})
	return v, nil
}

// ---------------------------------------------------------------- node groups / nodes / manifest / signs

func (a *App) requireNodes() *errors.Error {
	if a.nodes == nil {
		return notWired("nodes service")
	}
	return nil
}

// ListNodeGroups returns all node groups.
func (a *App) ListNodeGroups(ctx context.Context) ([]nodes.NodeGroupView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	return a.nodes.ListNodeGroups(ctx)
}

// CreateNodeGroup creates a node group.
func (a *App) CreateNodeGroup(ctx context.Context, actor Actor, name string) (*nodes.NodeGroupView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	v, e := a.nodes.CreateNodeGroup(ctx, name)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionNodeGroupCreated, "node_group", v.ID, audit.OutcomeSuccess, map[string]any{"name": v.Name})
	return v, nil
}

// UpdateNodeGroup renames a node group.
func (a *App) UpdateNodeGroup(ctx context.Context, actor Actor, id, name string) (*nodes.NodeGroupView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	v, e := a.nodes.RenameNodeGroup(ctx, id, name)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionNodeGroupUpdated, "node_group", v.ID, audit.OutcomeSuccess, map[string]any{"name": v.Name})
	return v, nil
}

// DeleteNodeGroup deletes a node group.
func (a *App) DeleteNodeGroup(ctx context.Context, actor Actor, id string) *errors.Error {
	if e := a.requireNodes(); e != nil {
		return e
	}
	if e := a.nodes.DeleteNodeGroup(ctx, id); e != nil {
		return e
	}
	a.recordAudit(ctx, actor, audit.ActionNodeGroupDeleted, "node_group", id, audit.OutcomeSuccess, nil)
	return nil
}

// StopNodeGroup stops every node of a group through a group-scoped emergency
// stop (authz evaluates it as a node-wide stop: NP_AUT207).
func (a *App) StopNodeGroup(ctx context.Context, actor Actor, gid, reason string) (*StopView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	if _, e := a.nodes.NodeGroup(ctx, gid); e != nil {
		return nil, e
	}
	return a.CreateStop(ctx, actor, StopInput{Scope: store.StopScopeGroup, TargetID: gid, Reason: reason})
}

// ListNodes returns nodes (group filter optional).
func (a *App) ListNodes(ctx context.Context, groupID string, includeRevoked bool) ([]nodes.NodeView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	return a.nodes.ListNodes(ctx, groupID, includeRevoked)
}

// GetNode returns one node.
func (a *App) GetNode(ctx context.Context, nodeID string) (*nodes.NodeView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	return a.nodes.GetNode(ctx, nodeID)
}

// RevokeNode revokes a node (reauth nodes.revoke is enforced by the caller).
func (a *App) RevokeNode(ctx context.Context, actor Actor, nodeID, reason string) *errors.Error {
	if e := a.requireNodes(); e != nil {
		return e
	}
	if e := a.nodes.RevokeNode(ctx, nodeID, reason); e != nil {
		return e
	}
	a.recordAudit(ctx, actor, audit.ActionNodeRevoked, "node", nodeID, audit.OutcomeSuccess, map[string]any{"reason": reason})
	return nil
}

// SetNodeGroup moves a node into a group.
func (a *App) SetNodeGroup(ctx context.Context, actor Actor, nodeID, groupID string) (*nodes.NodeView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	v, e := a.nodes.SetNodeGroup(ctx, nodeID, groupID)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionNodeGroupChanged, "node", nodeID, audit.OutcomeSuccess, map[string]any{"group_id": groupID})
	return v, nil
}

// PairingView is the Console pairing document.
type PairingView struct {
	PairingID  string   `json:"pairing_id"`
	Status     string   `json:"status"`
	Name       string   `json:"name,omitempty"`
	Platform   string   `json:"platform,omitempty"`
	Software   string   `json:"software,omitempty"`
	Host       string   `json:"host,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	NodeID     string   `json:"node_id,omitempty"`
	Mismatches int      `json:"mismatches"`
	HasKey     bool     `json:"has_node_key"`
	CreatedAt  int64    `json:"created_at"`
	ExpiresAt  int64    `json:"expires_at"`
	RevealedAt int64    `json:"revealed_at,omitempty"`
	DecidedAt  int64    `json:"decided_at,omitempty"`
	DecidedBy  string   `json:"decided_by,omitempty"`
}

func pairingView(p store.Pairing) PairingView {
	v := PairingView{
		PairingID: p.PairingID, Status: p.Status, Name: p.Name, Platform: p.Platform, Software: p.Software, Host: p.Host,
		NodeID: p.NodeID, Mismatches: p.Mismatches, HasKey: p.NodeKey != "", CreatedAt: p.CreatedAt, ExpiresAt: p.ExpiresAt,
		RevealedAt: p.RevealedAt, DecidedAt: p.DecidedAt, DecidedBy: p.DecidedBy,
	}
	if strings.TrimSpace(p.TagsJSON) != "" {
		_ = json.Unmarshal([]byte(p.TagsJSON), &v.Tags)
	}
	return v
}

// ListPairings returns pairing requests (status "" lists all).
func (a *App) ListPairings(ctx context.Context, status string) ([]PairingView, *errors.Error) {
	if a.st == nil {
		return nil, notWired("store")
	}
	_, _ = a.st.PairingExpireDue(ctx, a.clock.Now().Unix())
	rows, err := a.st.PairingList(ctx, status, 0)
	if err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("pairing listing failed")
	}
	out := make([]PairingView, 0, len(rows))
	for _, p := range rows {
		out = append(out, pairingView(p))
	}
	return out, nil
}

// DecidePairing approves (with the confirmation code) or denies a revealed
// pairing. Approval opens the one-shot manifest auto-approval window of the
// new node (nodes.Approve -> CreateNodeFromPairing).
//
// State errors follow the Console profile (docs/suzumemcp-errors-draft.md):
//   - already decided (approved/denied) or not yet confirmed (committed, no
//     revealed node_key): 409 CO_RES401 PAIRING_STATE_CONFLICT.
//   - expired or discarded: 410 NP_AUT206 PAIRING_EXPIRED, the SNP pairing
//     error relayed on this Console node operation.
//   - unknown pairing_id: 404 CO_RES301 CONSOLE_RESOURCE_NOT_FOUND.
//   - confirmation code mismatch: 403 NP_AUT205, and 410 NP_AUT206 on the
//     third mismatch (the pairing is discarded), as the pairing state machine
//     defines (docs/suzumemcp-server-implementation-plan.md PR-10).
func (a *App) DecidePairing(ctx context.Context, actor Actor, pairingID string, approve bool, code string) (*PairingView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	if a.st == nil {
		return nil, notWired("store")
	}
	// Mark due pairings expired first so a stale row is classified as expired
	// (410 NP_AUT206) rather than as unknown (404 CO_RES301).
	if _, err := a.st.PairingExpireDue(ctx, a.clock.Now().Unix()); err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("pairing expiry failed")
	}
	p, err := a.st.PairingGet(ctx, pairingID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("pairing does not exist")
		}
		return nil, errors.New("SV_SYS902").WithDetail("pairing lookup failed")
	}
	switch p.Status {
	case store.PairingApproved, store.PairingDenied:
		return nil, errors.New("CO_RES401").WithDetail("pairing has already been " + p.Status)
	case store.PairingExpired, store.PairingDiscarded:
		return nil, errors.New("NP_AUT206").WithDetail("pairing is expired or discarded")
	}
	if p.Status == store.PairingCommitted || p.NodeKey == "" {
		// Unconfirmed pairing: the Node has not revealed its node_key yet, so
		// there is nothing the human could have verified.
		return nil, errors.New("CO_RES401").WithDetail("pairing has not been confirmed (not revealed)")
	}
	if approve {
		res, e := a.nodes.Approve(ctx, pairingID, code, actor.ID)
		if e != nil {
			return nil, mapPairingDecisionError(e)
		}
		p, err := a.st.PairingGet(ctx, res.PairingID)
		if err != nil {
			return nil, errors.New("SV_SYS902").WithDetail("pairing lookup failed")
		}
		v := pairingView(p)
		a.recordAudit(ctx, actor, audit.ActionNodePairingApproved, "node", v.NodeID, audit.OutcomeSuccess, map[string]any{"pairing_id": v.PairingID})
		return &v, nil
	}
	if e := a.nodes.Deny(ctx, pairingID, actor.ID); e != nil {
		return nil, mapPairingDecisionError(e)
	}
	p, err = a.st.PairingGet(ctx, pairingID)
	if err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("pairing lookup failed")
	}
	v := pairingView(p)
	a.recordAudit(ctx, actor, audit.ActionNodePairingDenied, "pairing", v.PairingID, audit.OutcomeSuccess, nil)
	return &v, nil
}

// mapPairingDecisionError maps the pairing state errors that nodes.Approve /
// nodes.Deny can still report after the DecidePairing pre-check (a concurrent
// state change) onto the Console profile: already decided or unrevealed is
// 409 CO_RES401. Every other error (NP_AUT206 expired/discarded, NP_AUT205
// confirmation code mismatch, internal failures) keeps its canonical code.
func mapPairingDecisionError(e *errors.Error) *errors.Error {
	if e == nil {
		return nil
	}
	switch e.Code {
	case "NP_TRN107":
		return errors.New("CO_RES401").WithDetail(e.Detail)
	case "NP_AUT205":
		if e.Detail == "pairing has not been revealed yet" {
			return errors.New("CO_RES401").WithDetail(e.Detail)
		}
	}
	return e
}

// ListNodeRequests lists Node-originated requests.
func (a *App) ListNodeRequests(ctx context.Context, status string) ([]nodes.NodeRequestView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	a.nodes.NodeRequestsExpireDue(ctx)
	return a.nodes.ListNodeRequests(ctx, status, 0)
}

// NodeRequestDecision is the POST /console/v0/nodes/requests/{id}/decision
// body.
type NodeRequestDecision struct {
	Decision string          `json:"decision"` // approve | deny
	OptionID string          `json:"option_id,omitempty"`
	Value    json.RawMessage `json:"value,omitempty"`
}

// DecideNodeRequest answers a Node-originated request. For an approval the
// chosen option must be one of the request's options; for an input request
// the value is passed through.
func (a *App) DecideNodeRequest(ctx context.Context, actor Actor, id string, in NodeRequestDecision) (*nodes.NodeRequestView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	if a.st == nil {
		return nil, notWired("store")
	}
	approve := false
	switch in.Decision {
	case "approve":
		approve = true
	case "deny":
	default:
		return nil, invalidParam("decision must be approve or deny")
	}
	req, err := a.st.NodeRequestGet(ctx, id)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, errors.New("CO_RES301").WithDetail("node request does not exist")
		}
		return nil, errors.New("SV_SYS902").WithDetail("node request lookup failed")
	}
	var resp map[string]any
	if req.Kind == "approval" {
		var payload struct {
			Options []nodes.NodeRequestOption `json:"options"`
		}
		_ = json.Unmarshal([]byte(req.PayloadJSON), &payload)
		optionID := strings.TrimSpace(in.OptionID)
		if optionID == "" {
			return nil, invalidParam("option_id is required for an approval request")
		}
		optionKind := ""
		for _, o := range payload.Options {
			if o.ID == optionID {
				optionKind = o.Kind
				break
			}
		}
		if optionKind == "" {
			return nil, invalidParam("option_id is not one of the request options")
		}
		// The decision and the chosen option must agree: approve selects an
		// allow_* option and deny selects a reject_* option.
		isAllow := strings.HasPrefix(optionKind, "allow_")
		if approve != isAllow {
			return nil, invalidParam("decision does not match the option kind")
		}
		resp = map[string]any{"option_id": optionID}
	} else {
		if approve {
			if len(in.Value) == 0 || !json.Valid(in.Value) {
				return nil, invalidParam("value is required for an input request")
			}
			resp = map[string]any{"value": json.RawMessage(in.Value)}
		}
	}
	respJSON := ""
	if resp != nil {
		b, merr := json.Marshal(resp)
		if merr != nil {
			return nil, errors.New("SV_SYS902")
		}
		respJSON = string(b)
	}
	view, decided, e := a.nodes.DecideNodeRequest(ctx, id, approve, respJSON, actor.ID)
	if e != nil {
		return nil, e
	}
	if !decided {
		return nil, errors.New("SV_APR401").WithDetail("node request is already " + view.Status)
	}
	a.recordAudit(ctx, actor, audit.ActionNodeRequestDecided, "node_request", view.ID, audit.OutcomeSuccess, map[string]any{
		"node_id": view.NodeID, "decision": in.Decision,
	})
	return &view, nil
}

// GetNodeManifest returns the declared manifest with operations and docs.
func (a *App) GetNodeManifest(ctx context.Context, nodeID string) (*nodes.NodeManifestView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	return a.nodes.ManifestView(ctx, nodeID)
}

// ApproveNodeOperation records a human approval or rejection of a declared
// operation (reauth manifest.approve is enforced by the caller).
func (a *App) ApproveNodeOperation(ctx context.Context, actor Actor, nodeID, opName string, approve bool, reason string) (*nodes.ManifestOperationView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	if len(reason) > 1000 {
		return nil, invalidParam("reason is too long")
	}
	v, e := a.nodes.ApproveOperation(ctx, nodeID, opName, actor.ID, approve, reason)
	if e != nil {
		return nil, e
	}
	action := audit.ActionNodeOpRejected
	if approve {
		action = audit.ActionNodeOpApproved
	}
	a.recordAudit(ctx, actor, action, "node_operation", nodeID+"/"+v.Name, audit.OutcomeSuccess, map[string]any{
		"node_id": nodeID, "operation": v.Name, "status": v.Status, "operation_hash": v.Hash, "approved_hash": v.ApprovedHash,
	})
	return v, nil
}

// NodeDocApprovalView is the response of the Console doc approval.
type NodeDocApprovalView struct {
	NodeID     string `json:"node_id"`
	DocID      string `json:"doc_id"`
	Hash       string `json:"hash"`
	Status     string `json:"status"`
	GuideID    string `json:"guide_id,omitempty"`
	Promoted   bool   `json:"promoted"`
	ApprovedBy string `json:"approved_by,omitempty"`
	ApprovedAt int64  `json:"approved_at,omitempty"`
}

// ApproveNodeDoc approves (and promotes into guides) or rejects one
// quarantined node doc version. Until this approval the doc is only in
// node_docs and never appears in any guides listing.
func (a *App) ApproveNodeDoc(ctx context.Context, actor Actor, nodeID, docID, hash string, approve bool) (*NodeDocApprovalView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	if !approve {
		d, e := a.nodes.ApproveDoc(ctx, nodeID, docID, hash, actor.ID, false)
		if e != nil {
			return nil, e
		}
		a.recordAudit(ctx, actor, audit.ActionNodeDocRejected, "node_doc", nodeID+"/"+d.DocID, audit.OutcomeSuccess, map[string]any{"hash": d.Hash})
		return &NodeDocApprovalView{NodeID: nodeID, DocID: d.DocID, Hash: d.Hash, Status: d.ApprovalStatus}, nil
	}
	if a.guides == nil {
		return nil, notWired("guides service")
	}
	d, e := a.nodes.ApproveDoc(ctx, nodeID, docID, hash, actor.ID, true)
	if e != nil {
		return nil, e
	}
	title := strings.TrimSpace(d.Title)
	if title == "" {
		title = d.DocID
	}
	out := &NodeDocApprovalView{NodeID: nodeID, DocID: d.DocID, Hash: d.Hash, Status: d.ApprovalStatus, ApprovedBy: d.ApprovedBy, ApprovedAt: d.ApprovedAt}
	if g, ge := a.guides.PromoteNodeDoc(ctx, nodeID, d.DocID, title, d.Body); ge == nil && g != nil {
		out.GuideID, out.Promoted = g.ID, true
	} else {
		return nil, errors.New("SV_SYS902").WithDetail("approved doc could not be promoted to guides")
	}
	a.recordAudit(ctx, actor, audit.ActionNodeDocApproved, "node_doc", nodeID+"/"+d.DocID, audit.OutcomeSuccess, map[string]any{
		"hash": d.Hash, "guide_id": out.GuideID,
	})
	return out, nil
}

// ListSigns returns every node sign.
func (a *App) ListSigns(ctx context.Context) ([]nodes.SignView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	return a.nodes.ListSigns(ctx)
}

// SignInput is the PUT /console/v0/signs/{node_id} body.
type SignInput struct {
	State     string `json:"state"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

// SetSign forces a node sign.
func (a *App) SetSign(ctx context.Context, actor Actor, nodeID string, in SignInput) (*nodes.SignView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	v, e := a.nodes.SetSign(ctx, nodeID, in.State, actor.ID, in.ExpiresAt)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionSignSet, "node", nodeID, audit.OutcomeSuccess, map[string]any{"state": v.State, "expires_at": v.ExpiresAt})
	return v, nil
}

// ClearSign resets a node sign to free.
func (a *App) ClearSign(ctx context.Context, actor Actor, nodeID string) (*nodes.SignView, *errors.Error) {
	if e := a.requireNodes(); e != nil {
		return nil, e
	}
	v, e := a.nodes.ClearSign(ctx, nodeID)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionSignCleared, "node", nodeID, audit.OutcomeSuccess, nil)
	return v, nil
}

// ---------------------------------------------------------------- re-exported Console types

// The Console HTTP entry imports only core (plan §1.3 rule 3). These aliases
// expose the domain request/response documents of PR-11 through core so the
// handlers never import the guardrails or guides packages directly.
type (
	// GuardrailRuleInput is the POST/PUT body of /console/v0/guardrails/rules.
	GuardrailRuleInput = guardrails.RuleInput
	// GuardrailRuleView is one guardrails table rule.
	GuardrailRuleView = guardrails.Rule
	// GuardrailsView is the GET/PUT /console/v0/guardrails document.
	GuardrailsView = guardrails.GuardrailsView
	// SettingsView is the GET/PUT /console/v0/settings document.
	SettingsView = guardrails.SettingsView
	// FeaturesView is the GET/PUT /console/v0/features document.
	FeaturesView = guardrails.FeaturesView
	// MCPAliasesView is the GET /console/v0/mcp-aliases document.
	MCPAliasesView = guardrails.MCPAliasesView
	// MCPAliasInput is the POST /console/v0/mcp-aliases body.
	MCPAliasInput = guardrails.MCPAliasInput
	// MCPAliasView is one alias.
	MCPAliasView = guardrails.MCPAlias
	// GuideInput is the guide create/update body.
	GuideInput = guides.GuideInput
	// GuideView is a guide document.
	GuideView = guides.GuideView
	// ProposalInput is the guide proposal create body.
	ProposalInput = guides.ProposalInput
	// ProposalView is a guide proposal document.
	ProposalView = guides.ProposalView
)
