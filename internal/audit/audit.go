// Package audit is the L2 append-only audit log writer: it validates entries,
// redacts secrets from detail_json and appends rows through internal/store.
// audit_logs is append-only at the database level too (UPDATE and DELETE are
// rejected by SQLite triggers).
//
// Dependencies: store (L1), platform (L0).
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Actor types mirror the audit_logs.actor_type CHECK constraint.
const (
	ActorOwner  = store.AuditActorOwner
	ActorAI     = store.AuditActorAI
	ActorNode   = store.AuditActorNode
	ActorClient = store.AuditActorClient
	ActorSystem = store.AuditActorSystem
	ActorCLI    = store.AuditActorCLI
)

// Outcomes mirror the audit_logs.outcome CHECK constraint.
const (
	OutcomeSuccess = store.AuditOutcomeSuccess
	OutcomeFailure = store.AuditOutcomeFailure
	OutcomeDenied  = store.AuditOutcomeDenied
)

// Action type registry (plan §1.4: audit owns the action-type registry).
// PR-03 registers the events this PR emits; later PRs add their actions here.
const (
	// ActionServerKeyCreated is recorded by `suzumemcp init` for each server key.
	ActionServerKeyCreated = "server.key.created"
	// ActionOAuthTokenRefreshReuse is recorded when a used refresh token is
	// presented again and its whole token family is revoked (PR-06).
	ActionOAuthTokenRefreshReuse = "oauth.token.refresh_reuse"

	// PR-08: 8-digit code decisions, DCR approval_required, client CRUD.
	ActionOAuthCodeApproved     = "oauth.code.approved"
	ActionOAuthCodeDenied       = "oauth.code.denied"
	ActionOAuthDCRApproved      = "oauth.dcr.approved"
	ActionOAuthDCRDenied        = "oauth.dcr.denied"
	ActionOAuthClientCreated    = "oauth.client.created"
	ActionOAuthClientUpdated    = "oauth.client.updated"
	ActionOAuthClientRotated    = "oauth.client.secret_rotated"
	ActionOAuthClientDeleted    = "oauth.client.deleted"
	ActionPrincipalCreated      = "principal.created"
	ActionPrincipalUpdated      = "principal.updated"
	ActionPrincipalDeleted      = "principal.deleted"
	ActionPrincipalNotifySet    = "principal.notify.updated"
	ActionPrincipalWakeSet      = "principal.wake.updated"
	ActionPrincipalGrantsSet    = "principal.grants.updated"
	ActionPrincipalRevokeAll    = "principal.tokens.revoke_all"
	ActionPrincipalTokenIssued  = "principal.tokens.issued"
	ActionPrincipalTokenRevoked = "principal.tokens.revoked"
	ActionConsoleSessionRevoked = "console.session.revoked"

	// PR-09: local Console socket (consoleipc). `suzumectl admin recover`
	// revokes every session and token of the target principal; the ledger
	// records the fixed action name recovery_via_cli with actor_type "cli".
	ActionAdminRecoveryViaCLI = "recovery_via_cli"

	// PR-11: stops, guardrails, settings, features, mcp aliases, approvals,
	// guides, node groups, pairings, node requests, nodes, manifests and signs.
	ActionStopCreated          = "stop.created"
	ActionStopReleased         = "stop.released"
	ActionGuardrailsUpdated    = "guardrails.updated"
	ActionGuardrailRuleCreated = "guardrails.rule.created"
	ActionGuardrailRuleUpdated = "guardrails.rule.updated"
	ActionGuardrailRuleDeleted = "guardrails.rule.deleted"
	ActionSettingsUpdated      = "settings.updated"
	ActionFeaturesUpdated      = "features.updated"
	ActionMCPAliasCreated      = "mcp_alias.created"
	ActionMCPAliasDeleted      = "mcp_alias.deleted"
	ActionApprovalDecided      = "approval.decided"
	ActionGuideCreated         = "guide.created"
	ActionGuideUpdated         = "guide.updated"
	ActionGuideDeleted         = "guide.deleted"
	ActionGuideProposalCreated = "guide_proposal.created"
	ActionGuideProposalDecided = "guide_proposal.decided"
	ActionNodeGroupCreated     = "node_group.created"
	ActionNodeGroupUpdated     = "node_group.updated"
	ActionNodeGroupDeleted     = "node_group.deleted"
	ActionNodePairingApproved  = "node.pairing.approved"
	ActionNodePairingDenied    = "node.pairing.denied"
	ActionNodeRequestDecided   = "node.request.decided"
	ActionNodeRevoked          = "node.revoked"
	ActionNodeGroupChanged     = "node.group.changed"
	ActionNodeOpApproved       = "node.manifest.operation.approved"
	ActionNodeOpRejected       = "node.manifest.operation.rejected"
	ActionNodeDocApproved      = "node.manifest.doc.approved"
	ActionNodeDocRejected      = "node.manifest.doc.rejected"
	ActionSignSet              = "node.sign.set"
	ActionSignCleared          = "node.sign.cleared"
	// PR-12 job queue Console actions.
	ActionJobEnqueued  = "job.enqueued"
	ActionJobCancelled = "job.cancelled"

	// PR-13 files, shares and uploads Console/API actions.
	ActionFileRestored  = "file.restored"
	ActionFileDeleted   = "file.deleted"
	ActionShareRevoked  = "share.revoked"
	ActionUploadAborted = "upload.aborted"

	// PR-E4 screenshot (画面ログ) Console deletion: the immediate delete of a
	// stored screenshot is always recorded.
	ActionScreenshotDeleted = "screenshot.deleted"

	// PR-14 Board / mail Console actions.
	ActionMailDeleted            = "mail.deleted"
	ActionBoardThreadUpdated     = "board.thread.updated"
	ActionBoardThreadDeleted     = "board.thread.deleted"
	ActionBoardPostDeleted       = "board.post.deleted"
	ActionBoardSchemaUpdated     = "board.schema.updated"
	ActionBoardAttachmentDeleted = "board.attachment.deleted"

	// PR-15 share delivery denial (the unified external 404 keeps the real
	// reason SV_SHR301..304 only in the audit log / admin API) and read-only
	// WebDAV access denials and app-password management.
	ActionShareAccessDenied     = "share.access_denied"
	ActionDAVAccessDenied       = "dav.access_denied"
	ActionDAVAppPasswordIssued  = "dav.app_password.issued"
	ActionDAVAppPasswordRevoked = "dav.app_password.revoked"

	// PR-16 MCP Profile: every tools/call execution is recorded (arguments are
	// redacted), and enabling/disabling the optional ai_* tools through the
	// Console features document is audited.
	ActionMCPToolCalled     = "mcp.tool.called"
	ActionMCPToolsAiUpdated = "mcp.ai_tools.updated"

	// Console AI activity review (POST /console/v0/activity/{id}/review): every
	// review of an AI activity row is appended to audit_logs, which is also
	// where the activity's review history is read from (no new table).
	ActionActivityReviewed = "activity.reviewed"

	// PR-S2 Console device-key registration
	// (POST /console/v0/auth/device-keys): every accepted registration and
	// every rejected attempt is recorded. Detail carries alg, key_id and jkt
	// (never the public key bytes or any secret).
	ActionConsoleDeviceKeyRegistered = "console.device_key.registered"
	ActionConsoleDeviceKeyDenied     = "console.device_key.denied"
)

var registeredActions = map[string]struct{}{
	ActionServerKeyCreated:       {},
	ActionOAuthTokenRefreshReuse: {},

	ActionOAuthCodeApproved:     {},
	ActionOAuthCodeDenied:       {},
	ActionOAuthDCRApproved:      {},
	ActionOAuthDCRDenied:        {},
	ActionOAuthClientCreated:    {},
	ActionOAuthClientUpdated:    {},
	ActionOAuthClientRotated:    {},
	ActionOAuthClientDeleted:    {},
	ActionPrincipalCreated:      {},
	ActionPrincipalUpdated:      {},
	ActionPrincipalDeleted:      {},
	ActionPrincipalNotifySet:    {},
	ActionPrincipalWakeSet:      {},
	ActionPrincipalGrantsSet:    {},
	ActionPrincipalRevokeAll:    {},
	ActionPrincipalTokenIssued:  {},
	ActionPrincipalTokenRevoked: {},
	ActionConsoleSessionRevoked: {},
	ActionAdminRecoveryViaCLI:   {},

	ActionStopCreated:                {},
	ActionStopReleased:               {},
	ActionGuardrailsUpdated:          {},
	ActionGuardrailRuleCreated:       {},
	ActionGuardrailRuleUpdated:       {},
	ActionGuardrailRuleDeleted:       {},
	ActionSettingsUpdated:            {},
	ActionFeaturesUpdated:            {},
	ActionMCPAliasCreated:            {},
	ActionMCPAliasDeleted:            {},
	ActionApprovalDecided:            {},
	ActionGuideCreated:               {},
	ActionGuideUpdated:               {},
	ActionGuideDeleted:               {},
	ActionGuideProposalCreated:       {},
	ActionGuideProposalDecided:       {},
	ActionNodeGroupCreated:           {},
	ActionNodeGroupUpdated:           {},
	ActionNodeGroupDeleted:           {},
	ActionNodePairingApproved:        {},
	ActionNodePairingDenied:          {},
	ActionNodeRequestDecided:         {},
	ActionNodeRevoked:                {},
	ActionNodeGroupChanged:           {},
	ActionNodeOpApproved:             {},
	ActionNodeOpRejected:             {},
	ActionNodeDocApproved:            {},
	ActionNodeDocRejected:            {},
	ActionSignSet:                    {},
	ActionSignCleared:                {},
	ActionJobEnqueued:                {},
	ActionJobCancelled:               {},
	ActionFileRestored:               {},
	ActionFileDeleted:                {},
	ActionShareRevoked:               {},
	ActionUploadAborted:              {},
	ActionScreenshotDeleted:          {},
	ActionMailDeleted:                {},
	ActionBoardThreadUpdated:         {},
	ActionBoardThreadDeleted:         {},
	ActionBoardPostDeleted:           {},
	ActionBoardSchemaUpdated:         {},
	ActionBoardAttachmentDeleted:     {},
	ActionShareAccessDenied:          {},
	ActionDAVAccessDenied:            {},
	ActionDAVAppPasswordIssued:       {},
	ActionDAVAppPasswordRevoked:      {},
	ActionMCPToolCalled:              {},
	ActionMCPToolsAiUpdated:          {},
	ActionActivityReviewed:           {},
	ActionConsoleDeviceKeyRegistered: {},
	ActionConsoleDeviceKeyDenied:     {},
}

// IsRegisteredAction reports whether action is in the action-type registry.
func IsRegisteredAction(action string) bool {
	_, ok := registeredActions[action]
	return ok
}

// RegisteredActions returns every registered action type in ascending order.
// It backs GET /console/v0/audit/action-types; the returned slice is a copy,
// so callers cannot mutate the registry.
func RegisteredActions() []string {
	out := make([]string, 0, len(registeredActions))
	for action := range registeredActions {
		out = append(out, action)
	}
	sort.Strings(out)
	return out
}

// ErrInvalidEntry marks an audit entry rejected before reaching the database.
var ErrInvalidEntry = errors.New("audit: invalid entry")

// Entry is a caller-supplied audit event. Detail is an arbitrary JSON-like
// map whose sensitive keys are replaced with "[REDACTED]" before storage.
type Entry struct {
	ActorType  string
	ActorID    string
	Action     string
	TargetType string
	TargetID   string
	Outcome    string
	RequestID  string
	IPHash     string
	Detail     map[string]any
}

// Appender appends one row to audit_logs. Both *store.Store and *store.Tx
// satisfy it, so an audit row can join (or form) its own transaction.
type Appender interface {
	AppendAuditLog(ctx context.Context, e store.AuditLog) (int64, error)
}

// Recorder writes audit entries stamped by a platform.Clock.
type Recorder struct {
	clock platform.Clock
}

// NewRecorder returns a Recorder using clock (nil means platform.RealClock).
func NewRecorder(clock platform.Clock) *Recorder {
	if clock == nil {
		clock = platform.RealClock{}
	}
	return &Recorder{clock: clock}
}

// Record validates e, redacts its detail and inserts one audit_logs row via
// app. It only ever INSERTs. Validation failures wrap ErrInvalidEntry.
func (r *Recorder) Record(ctx context.Context, app Appender, e Entry) (int64, error) {
	if app == nil {
		return 0, fmt.Errorf("%w: nil appender", ErrInvalidEntry)
	}
	if !validActor(e.ActorType) {
		return 0, fmt.Errorf("%w: actor_type must be owner, ai, node, client, system or cli", ErrInvalidEntry)
	}
	if !validOutcome(e.Outcome) {
		return 0, fmt.Errorf("%w: outcome must be success, failure or denied", ErrInvalidEntry)
	}
	if !IsRegisteredAction(e.Action) {
		return 0, fmt.Errorf("%w: action %q is not in the action registry", ErrInvalidEntry, e.Action)
	}
	detail, err := RedactDetail(e.Detail)
	if err != nil {
		return 0, err
	}
	clock := r.clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	return app.AppendAuditLog(ctx, store.AuditLog{
		TS:         clock.Now().Unix(),
		ActorType:  e.ActorType,
		ActorID:    e.ActorID,
		Action:     e.Action,
		TargetType: e.TargetType,
		TargetID:   e.TargetID,
		Outcome:    e.Outcome,
		RequestID:  e.RequestID,
		IPHash:     e.IPHash,
		DetailJSON: detail,
	})
}

func validActor(actor string) bool {
	switch actor {
	case ActorOwner, ActorAI, ActorNode, ActorClient, ActorSystem, ActorCLI:
		return true
	}
	return false
}

func validOutcome(outcome string) bool {
	switch outcome {
	case OutcomeSuccess, OutcomeFailure, OutcomeDenied:
		return true
	}
	return false
}

// RedactDetail serialises detail as a JSON object after replacing every
// sensitive value with platform.Redacted. Keys are matched with
// platform.IsSensitiveKey (case-insensitive; tokens, secrets, private keys,
// cookies, codes, passwords, ...). []byte values are always redacted because
// they are what secret material usually is. nil or empty detail returns ""
// (stored as SQL NULL). The result is deterministic (encoding/json sorts map
// keys).
func RedactDetail(detail map[string]any) (string, error) {
	if len(detail) == 0 {
		return "", nil
	}
	redacted := make(map[string]any, len(detail))
	for k, v := range detail {
		redacted[k] = RedactValue(k, v)
	}
	b, err := json.Marshal(redacted)
	if err != nil {
		return "", fmt.Errorf("audit: detail is not JSON serialisable: %v", err)
	}
	return string(b), nil
}

// RedactValue returns v with secret material removed. When key names a
// sensitive attribute the whole value becomes platform.Redacted; otherwise
// maps, slices and structs (via their JSON form) are walked and their own
// sensitive keys redacted.
func RedactValue(key string, v any) any {
	if platform.IsSensitiveKey(key) {
		return platform.Redacted
	}
	switch t := v.(type) {
	case nil:
		return nil
	case []byte:
		return platform.Redacted
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, child := range t {
			out[k] = RedactValue(k, child)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, child := range t {
			out[i] = RedactValue("", child)
		}
		return out
	case string, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64:
		return v
	default:
		// Structs, typed maps/slices and other JSON-marshalable values: pass
		// through their JSON form so field names are checked too.
		b, err := json.Marshal(v)
		if err != nil {
			return platform.Redacted
		}
		var out any
		if err := json.Unmarshal(b, &out); err != nil {
			return platform.Redacted
		}
		return RedactValue("", out)
	}
}
