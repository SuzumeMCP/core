package core

import (
	"context"
	"log/slog"
	"strings"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/board"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/guardrails"
	"github.com/SuzumeMCP/server/internal/guides"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/principals"
	"github.com/SuzumeMCP/server/internal/store"
)

// Options configures New. OAuth, Principals and ConsoleAuth are required.
type Options struct {
	OAuth       *oauth.Service
	Principals  *principals.Service
	ConsoleAuth *consoleauth.Service
	// Auditor writes the append-only audit log; nil uses a Recorder on Clock.
	Auditor *audit.Recorder
	Clock   platform.Clock
	Logger  *slog.Logger

	// PR-11 administration services. They are optional so that earlier
	// wiring (OAuth only) still builds an App; a PR-11 use case called
	// without them answers CO_CFG101.
	Guardrails *guardrails.Service
	Guides     *guides.Service
	Nodes      *nodes.Service
	Authz      *authz.Engine
	Store      *store.Store
	// Jobs is the PR-12 job queue service.
	Jobs *jobs.Service
	// Files is the PR-13 virtual FS / CAS / share / upload service.
	Files *files.Service
	// Events is the PR-14 event registry (seq / stream_epoch / long-poll / SSE hub).
	Events *events.Service
	// Board is the PR-14 Board / mail / attachments / schema service.
	Board *board.Service
	// KEK encrypts idempotent MCP responses stored in
	// idempotency_keys.response_json_enc (AES-256-GCM, Q6 A). Required when a
	// non-job MCP tool carries an idempotency_key.
	KEK *svcrypto.KEK
}

// App is the transport-independent use-case gateway shared by the HTTP
// entries and the local Console socket.
type App struct {
	oauth       *oauth.Service
	principals  *principals.Service
	consoleauth *consoleauth.Service
	auditor     *audit.Recorder
	clock       platform.Clock
	log         *slog.Logger
	gen         *platform.Generator

	guardrails *guardrails.Service
	guides     *guides.Service
	nodes      *nodes.Service
	authz      *authz.Engine
	st         *store.Store
	jobs       *jobs.Service
	files      *files.Service
	events     *events.Service
	board      *board.Service
	kek        *svcrypto.KEK

	// nodeEdits holds the pending Server-side continuations of file_edit on
	// Node paths (PR-D1, in-process only).
	nodeEdits *nodeEditRegistry
}

// New builds an App. It fails with CO_CFG101 when a required service is nil.
func New(opts Options) (*App, error) {
	if opts.OAuth == nil {
		return nil, errors.NewInvalidConfig("core: oauth service is required")
	}
	if opts.Principals == nil {
		return nil, errors.NewInvalidConfig("core: principals service is required")
	}
	if opts.ConsoleAuth == nil {
		return nil, errors.NewInvalidConfig("core: consoleauth service is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	auditor := opts.Auditor
	if auditor == nil {
		auditor = audit.NewRecorder(clock)
	}
	app := &App{
		oauth:       opts.OAuth,
		principals:  opts.Principals,
		consoleauth: opts.ConsoleAuth,
		auditor:     auditor,
		clock:       clock,
		log:         opts.Logger,
		gen:         platform.NewGenerator(clock),
		guardrails:  opts.Guardrails,
		guides:      opts.Guides,
		nodes:       opts.Nodes,
		authz:       opts.Authz,
		st:          opts.Store,
		jobs:        opts.Jobs,
		files:       opts.Files,
		events:      opts.Events,
		board:       opts.Board,
		kek:         opts.KEK,
		nodeEdits:   &nodeEditRegistry{pending: map[string]pendingNodeFileOp{}},
	}
	if app.jobs != nil {
		// PR-D1: resume a pending Node file_edit after its std.fs.read job
		// result is accepted (std.fs.read -> Server diff -> std.fs.write).
		app.jobs.SetResultHook(app.onJobResult)
	}
	return app, nil
}

// OAuth returns the wired OAuth domain service (lookups the Console API and
// the socket need without going through a use case, e.g. ResolveDecisionTarget).
func (a *App) OAuth() *oauth.Service { return a.oauth }

// Principals returns the wired principal domain service.
func (a *App) Principals() *principals.Service { return a.principals }

// ConsoleAuth returns the wired Console authentication service.
func (a *App) ConsoleAuth() *consoleauth.Service { return a.consoleauth }

// Auditor returns the audit recorder shared by every use case.
func (a *App) Auditor() *audit.Recorder { return a.auditor }

// Guardrails returns the wired guardrails/settings/features/aliases service.
func (a *App) Guardrails() *guardrails.Service { return a.guardrails }

// Guides returns the wired guides domain service.
func (a *App) Guides() *guides.Service { return a.guides }

// Nodes returns the wired nodes domain service.
func (a *App) Nodes() *nodes.Service { return a.nodes }

// Authz returns the single authorization engine.
func (a *App) Authz() *authz.Engine { return a.authz }

// Jobs returns the wired job queue service.
func (a *App) Jobs() *jobs.Service { return a.jobs }

// Files returns the wired files domain service.
func (a *App) Files() *files.Service { return a.files }

// Events returns the wired event registry service (nil when not wired).
func (a *App) Events() *events.Service { return a.events }

// Board returns the wired Board domain service (nil when not wired).
func (a *App) Board() *board.Service { return a.board }

// Clock returns the time source of the gateway.
func (a *App) Clock() platform.Clock { return a.clock }

// Actor identifies who performed a use case for the audit log.
//
// Type is one of the audit_logs.actor_type values ("owner" for an
// authenticated Console session, "cli" for the local Console socket). ID is
// the audit actor_id: the admin principal ID for a session, or the OS user
// name of the socket peer for a CLI operation.
//
// PrincipalID is the admin principal an approval is attributed to (stored in
// oauth_authorize_requests.decided_by and carried into the issued token's
// principal_id). The Console API passes the session principal; the socket
// leaves it empty unless the client names one, and the use case then resolves
// the single active Console administrator.
type Actor struct {
	Type        string
	ID          string
	PrincipalID string
	RequestID   string
	IPHash      string
	// AuthMethod / KeyID carry the Console authentication identity of an
	// authenticated Console request (session_cookie, device_key_rfc9421 or
	// device_key_dpop; and the authenticating device key's key_id for
	// per-request device-key authentication). They are written to
	// audit_logs.detail_json as auth_method / key_id. CLI actors leave them
	// empty.
	AuthMethod string
	KeyID      string
}

// recordAudit appends one audit entry. Plaintext approval codes, tokens and
// secrets must never be placed in detail (the audit recorder also redacts by
// key name as a second line of defence).
func (a *App) recordAudit(ctx context.Context, actor Actor, action, targetType, targetID, outcome string, detail map[string]any) {
	if a.auditor == nil || a.consoleauth == nil {
		return
	}
	app := a.consoleauth.AuditAppender()
	if app == nil {
		return
	}
	if actor.AuthMethod != "" {
		detail = consoleauth.WithAuditIdentity(detail, actor.AuthMethod, actor.KeyID)
	}
	if _, err := a.auditor.Record(ctx, app, audit.Entry{
		ActorType:  actor.Type,
		ActorID:    actor.ID,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Outcome:    outcome,
		RequestID:  actor.RequestID,
		IPHash:     actor.IPHash,
		Detail:     detail,
	}); err != nil && a.log != nil {
		a.log.Error("core: audit record failed", "action", action)
	}
}

// ---------------------------------------------------------------- admin recover

// RecoverResult is the response of the local `admin recover --principal <id>`
// operation.
type RecoverResult struct {
	PrincipalID     string `json:"principal_id"`
	TokensRevoked   int64  `json:"tokens_revoked"`
	SessionsRevoked int64  `json:"sessions_revoked"`
	Action          string `json:"action"`
}

// AdminRecover revokes every Console session and every access/refresh token of
// principalID (the same use case as POST /console/v0/principals/{id}/revoke-all)
// and records the audit action recovery_via_cli. The caller's actor_type is
// "cli" for the local socket.
func (a *App) AdminRecover(ctx context.Context, actor Actor, principalID string) (*RecoverResult, *errors.Error) {
	principalID = strings.TrimSpace(principalID)
	if principalID == "" {
		return nil, errors.New("SV_REQ102").WithDetail("principal_id is required")
	}
	// Resolve the canonical principal from the store so the response and the
	// audit record carry the stored ID, never a caller-supplied string echoed
	// back. Missing principals are 404 CO_RES301 (same as RevokeAll).
	p, e := a.principals.Get(ctx, principalID)
	if e != nil {
		return nil, e
	}
	canonicalID := p.ID
	tokens, sessions, e := a.principals.RevokeAll(ctx, canonicalID)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionAdminRecoveryViaCLI, "principal", canonicalID, audit.OutcomeSuccess, map[string]any{
		"tokens_revoked":   tokens,
		"sessions_revoked": sessions,
	})
	return &RecoverResult{
		PrincipalID:     canonicalID,
		TokensRevoked:   tokens,
		SessionsRevoked: sessions,
		Action:          audit.ActionAdminRecoveryViaCLI,
	}, nil
}

// ---------------------------------------------------------------- OAuth 8-digit code

// defaultConsoleAdmin returns the ID of the single active Console
// administrator. The local socket has no session principal, so an approval
// without an explicit principal is attributed to that administrator; zero or
// several candidates is an invalid parameter asking for principal_id.
func (a *App) defaultConsoleAdmin(ctx context.Context) (string, *errors.Error) {
	views, e := a.principals.List(ctx, "owner", "active")
	if e != nil {
		return "", e
	}
	var admins []string
	for _, v := range views {
		if v.IsConsoleAdmin {
			admins = append(admins, v.ID)
		}
	}
	switch len(admins) {
	case 1:
		return admins[0], nil
	case 0:
		return "", errors.New("SV_REQ102").WithDetail("no active console admin principal; pass principal_id")
	default:
		return "", errors.New("SV_REQ102").WithDetail("multiple active console admin principals; pass principal_id")
	}
}

// DecideOAuthCode approves or denies an 8-digit authorization request. It is
// the single use case behind POST /console/v0/oauth/code/decide and the local
// `oauth code approve|deny <request_id>` operations: identical state
// transitions (oauth.Service.DecideCode: 404 SV_OAU301, 409 SV_APR401,
// 410 SV_OAU302, danger phishing warning requires acknowledge) and identical
// audit actions (oauth.code.approved / oauth.code.denied). The plaintext
// approval code is never part of the audit detail.
func (a *App) DecideOAuthCode(ctx context.Context, actor Actor, requestID string, approve, acknowledge bool, reason string) (*oauth.DecideResult, *errors.Error) {
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		return nil, errors.New("SV_REQ102").WithDetail("request_id is required")
	}
	if len(reason) > 1000 {
		return nil, errors.New("SV_REQ102").WithDetail("reason is too long")
	}
	decidedBy := strings.TrimSpace(actor.PrincipalID)
	if decidedBy == "" {
		adminID, e := a.defaultConsoleAdmin(ctx)
		if e != nil {
			if approve {
				return nil, e
			}
			// A denial does not require a principal; leave decided_by empty.
			adminID = ""
		}
		decidedBy = adminID
	}
	res, derr := a.oauth.DecideCode(ctx, requestID, approve, acknowledge, reason, decidedBy)
	if derr != nil {
		return nil, derr
	}
	action := audit.ActionOAuthCodeDenied
	if approve {
		action = audit.ActionOAuthCodeApproved
	}
	a.recordAudit(ctx, actor, action, "oauth_authorize_request", res.RequestID, audit.OutcomeSuccess, map[string]any{
		"client_id":                 res.ClientID,
		"decision":                  res.Decision,
		"redirect_uri":              res.RedirectURI,
		"phishing_level":            res.PhishingWarning.Level,
		"acknowledge_redirect_host": res.AcknowledgedRedirectHost,
		"reason":                    reason,
	})
	return res, nil
}

// ---------------------------------------------------------------- DCR approval

// ListPendingDCR returns the pending_approval DCR clients (after deleting the
// expired ones), identical to GET /console/v0/oauth/dcr/pending.
func (a *App) ListPendingDCR(ctx context.Context) ([]oauth.DCRClientView, *errors.Error) {
	return a.oauth.ListPendingDCR(ctx)
}

// ApproveDCR approves a pending DCR client. It is the single use case behind
// POST /console/v0/oauth/dcr/{client_id}/approve and the local
// `oauth dcr approve <client_id>` operation: identical state transitions
// (oauth.Service.ApproveDCR: 404 SV_REQ301, 409 SV_APR401 with detail.state)
// and audit action oauth.dcr.approved. approved_by is the audit actor ID (the
// session principal for the Console API, the OS user name for the socket).
func (a *App) ApproveDCR(ctx context.Context, actor Actor, clientID string) (*oauth.DCRClientView, *errors.Error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return nil, errors.New("SV_REQ102").WithDetail("client_id is required")
	}
	view, clientName, e := a.oauth.ApproveDCR(ctx, clientID, actor.ID)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionOAuthDCRApproved, "oauth_client", clientID, audit.OutcomeSuccess, map[string]any{
		"client_name":         clientName,
		"registration_method": view.RegistrationMethod,
		"redirect_hosts":      view.RedirectHosts,
		"scope":               view.Scope,
		"phishing_level":      view.PhishingWarning.Level,
	})
	return view, nil
}

// DCRDenyResult is the response of the Console API deny endpoint and the
// local `oauth dcr deny <client_id>` operation. ClientID is the canonical ID
// read from the stored registration (never the caller-supplied path fragment).
type DCRDenyResult struct {
	ClientID   string `json:"client_id"`
	ClientName string `json:"-"`
	Status     string `json:"status"`
	Deleted    bool   `json:"deleted"`
}

// DenyDCR rejects a pending DCR client (deleted immediately so the client_id
// can never be reused). Identical to POST /console/v0/oauth/dcr/{client_id}/deny
// and the local `oauth dcr deny <client_id>` operation: state transition
// through oauth.Service.DenyDCR and audit action oauth.dcr.denied.
func (a *App) DenyDCR(ctx context.Context, actor Actor, clientID, reason string) (*DCRDenyResult, *errors.Error) {
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return nil, errors.New("SV_REQ102").WithDetail("client_id is required")
	}
	if len(reason) > 1000 {
		return nil, errors.New("SV_REQ102").WithDetail("reason is too long")
	}
	// Resolve the stored client first so the response and audit carry the
	// canonical client_id from the database rather than echoing the path.
	view, e := a.oauth.GetDCR(ctx, clientID)
	if e != nil {
		return nil, e
	}
	canonicalID := view.ClientID
	clientName, e := a.oauth.DenyDCR(ctx, canonicalID, reason)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionOAuthDCRDenied, "oauth_client", canonicalID, audit.OutcomeSuccess, map[string]any{
		"client_name": clientName,
		"reason":      reason,
		"deleted":     true,
	})
	return &DCRDenyResult{ClientID: canonicalID, ClientName: clientName, Status: "denied", Deleted: true}, nil
}
