package consoleentry

import (
	"bytes"
	"context"
	"net/http"
	"strconv"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
)

// Route paths of the PR-08 Console OAuth administration API and principal
// management API.
const (
	PathOAuthCodeLookup = "/console/v0/oauth/code/lookup"
	PathOAuthCodeDecide = "/console/v0/oauth/code/decide"
	PathOAuthDCRPending = "/console/v0/oauth/dcr/pending"
	PathOAuthDCRClient  = "/console/v0/oauth/dcr/{client_id}"
	PathOAuthDCRApprove = "/console/v0/oauth/dcr/{client_id}/approve"
	PathOAuthDCRDeny    = "/console/v0/oauth/dcr/{client_id}/deny"
	PathOAuthClients    = "/console/v0/oauth/clients"
	PathOAuthClient     = "/console/v0/oauth/clients/{id}"

	PathPrincipals         = "/console/v0/principals"
	PathPrincipal          = "/console/v0/principals/{id}"
	PathPrincipalNotify    = "/console/v0/principals/{id}/notify"
	PathPrincipalWake      = "/console/v0/principals/{id}/wake"
	PathPrincipalGrants    = "/console/v0/principals/{id}/grants"
	PathPrincipalRevokeAll = "/console/v0/principals/{id}/revoke-all"
	PathPrincipalTokens    = "/console/v0/principals/{id}/tokens"
	PathPrincipalToken     = "/console/v0/principals/{id}/tokens/{tid}"
	PathTokens             = "/console/v0/tokens"
	PathSessions           = "/console/v0/sessions"
	PathSession            = "/console/v0/sessions/{id}"
)

// writeAPIError writes a typed domain error; retryAfter > 0 adds the
// Retry-After header of a 429 CO_AUT501 lockout.
func writeAPIError(w http.ResponseWriter, e *errors.Error, retryAfter int) {
	if e == nil {
		httpapi.WriteCode(w, "SV_SYS902")
		return
	}
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	switch e.Code {
	case "CO_AUT501", "CO_AUT202", "CO_AUT203", "CO_AUT201", "CO_AUT205":
		w.Header().Set("Cache-Control", "no-store")
	}
	httpapi.WriteError(w, e)
}

// recordAudit appends one audit entry through internal/audit; the store
// appender is owned by consoleauth so entry/console never imports store.
// Secrets and plaintext approval codes must never be put in detail. When the
// request carries an authenticated Console session, detail also records the
// authentication identity (auth_method, and key_id for per-request device-key
// authentication) required by the audit specification.
func (h *handler) recordAudit(ctx context.Context, actorID, action, targetType, targetID, outcome string, detail map[string]any, ipHash string) {
	if h.auditor == nil {
		return
	}
	if sess, ok := consoleauth.SessionFromContext(ctx); ok {
		detail = consoleauth.WithAuditIdentity(detail, sess.AuditAuthMethod(), sess.KeyID)
	}
	if _, err := h.auditor.Record(ctx, h.svc.AuditAppender(), audit.Entry{
		ActorType:  audit.ActorOwner,
		ActorID:    actorID,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Outcome:    outcome,
		RequestID:  httpapi.RequestID(ctx),
		IPHash:     ipHash,
		Detail:     detail,
	}); err != nil && h.log != nil {
		h.log.Error("console: audit record failed", "action", action)
	}
}

// ownerActor builds the core.Actor for an authenticated Console session: the
// audit actor is the principal (actor_type "owner") and approvals are
// attributed to that principal. The local console socket uses actor_type "cli".
// AuthMethod / KeyID carry the audit authentication identity of the session
// (session_cookie, or device_key_rfc9421 / device_key_dpop with the device
// key's key_id).
func (h *handler) ownerActor(r *http.Request, sess *consoleauth.SessionInfo) core.Actor {
	return core.Actor{
		Type:        audit.ActorOwner,
		ID:          sess.PrincipalID,
		PrincipalID: sess.PrincipalID,
		RequestID:   httpapi.RequestID(r.Context()),
		IPHash:      h.svc.BucketIP(r),
		AuthMethod:  sess.AuditAuthMethod(),
		KeyID:       sess.KeyID,
	}
}

// readJSONBody checks the Content-Type and returns the request body. When the
// body is empty and optional is true it returns nil, true without an error.
func readJSONBody(w http.ResponseWriter, r *http.Request, optional bool) ([]byte, bool) {
	body, f := readBody(w, r)
	if f != nil {
		writeFault(w, f)
		return nil, false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		if optional {
			return nil, true
		}
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is required"))
		return nil, false
	}
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ103", "Content-Type must be application/json"))
		return nil, false
	}
	return trimmed, true
}

// ---------------------------------------------------------------- 8-digit code

func (h *handler) handleOAuthCodeLookup(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(body, &req); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	res, retryAfter, e := h.oauth.LookupCode(r.Context(), sess.PrincipalID, req.Code, h.svc.BucketIP(r))
	if e != nil {
		writeAPIError(w, e, retryAfter)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) handleOAuthCodeDecide(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var req struct {
		RequestID               string `json:"request_id"`
		Code                    string `json:"code"`
		Decision                string `json:"decision"`
		AcknowledgeRedirectHost bool   `json:"acknowledge_redirect_host"`
		Reason                  string `json:"reason"`
	}
	if err := decodeJSON(body, &req); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	if req.Decision != "approve" && req.Decision != "deny" {
		writeAPIError(w, errors.New("SV_REQ102").WithDetail("decision must be approve or deny"), 0)
		return
	}
	if len(req.Reason) > 1000 {
		writeAPIError(w, errors.New("SV_REQ102").WithDetail("reason is too long"), 0)
		return
	}
	ctx := r.Context()
	target, e := h.oauth.ResolveDecisionTarget(ctx, req.RequestID, req.Code)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	// Single-use reauth bound to target_id = request_id (403 CO_AUT202 on a
	// missing token, wrong target_id or reuse).
	if f := h.svc.CheckReauth(ctx, sess, r.Header.Get(consoleauth.ReauthHeaderName), consoleauth.ScopeOAuthDecide, target.RequestID); f != nil {
		writeFault(w, f)
		return
	}
	approve := req.Decision == "approve"
	// Same core use case as the local console socket (oauth code approve/deny):
	// state transition and audit record (oauth.code.approved/denied) live in core.
	res, derr := h.core.DecideOAuthCode(ctx, h.ownerActor(r, sess), target.RequestID, approve, req.AcknowledgeRedirectHost, req.Reason)
	if derr != nil {
		writeAPIError(w, derr, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, res)
}

// ---------------------------------------------------------------- DCR approval

func (h *handler) handleDCRPending(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListPendingDCR(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleDCRGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	clientID := r.PathValue("client_id")
	view, e := h.oauth.GetDCR(r.Context(), clientID)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleDCRApprove(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	// Body is optional ({"approve": true}); parse when present so malformed
	// JSON is rejected.
	if body, ok := readJSONBody(w, r, true); !ok {
		return
	} else if len(body) > 0 {
		var req struct {
			Approve *bool `json:"approve,omitempty"`
		}
		if err := decodeJSON(body, &req); err != nil {
			writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
			return
		}
		if req.Approve != nil && !*req.Approve {
			writeAPIError(w, errors.New("SV_REQ102").WithDetail("approve must be true; use /deny to reject"), 0)
			return
		}
	}
	ctx := r.Context()
	clientID := r.PathValue("client_id")
	if f := h.svc.CheckReauth(ctx, sess, r.Header.Get(consoleauth.ReauthHeaderName), consoleauth.ScopeOAuthDecide, clientID); f != nil {
		writeFault(w, f)
		return
	}
	view, e := h.core.ApproveDCR(ctx, h.ownerActor(r, sess), clientID)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleDCRDeny(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	var req struct {
		Reason string `json:"reason,omitempty"`
	}
	body, ok := readJSONBody(w, r, true)
	if !ok {
		return
	}
	if len(body) > 0 {
		if err := decodeJSON(body, &req); err != nil {
			writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
			return
		}
	}
	if len(req.Reason) > 1000 {
		writeAPIError(w, errors.New("SV_REQ102").WithDetail("reason is too long"), 0)
		return
	}
	ctx := r.Context()
	clientID := r.PathValue("client_id")
	if f := h.svc.CheckReauth(ctx, sess, r.Header.Get(consoleauth.ReauthHeaderName), consoleauth.ScopeOAuthDecide, clientID); f != nil {
		writeFault(w, f)
		return
	}
	res, e := h.core.DenyDCR(ctx, h.ownerActor(r, sess), clientID, req.Reason)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	// res.ClientID is the canonical stored client_id, not the URL path fragment.
	httpapi.WriteJSON(w, http.StatusOK, res)
}

// ---------------------------------------------------------------- clients CRUD

func (h *handler) handleClientsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.oauth.ListClients(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleClientCreate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in oauth.ClientCreateInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	ctx := r.Context()
	view, e := h.oauth.CreateClient(ctx, in, sess.PrincipalID)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionOAuthClientCreated, "oauth_client", view.ClientID, audit.OutcomeSuccess, map[string]any{
		"client_name":         view.ClientName,
		"redirect_hosts":      view.RedirectHosts,
		"scope":               view.Scope,
		"is_trusted_console":  view.IsTrustedConsole,
		"registration_method": view.RegistrationMethod,
	}, h.svc.BucketIP(r))
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusCreated, view)
}

func (h *handler) handleClientGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.oauth.GetClient(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleClientUpdate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in oauth.ClientUpdateInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	ctx := r.Context()
	clientID := r.PathValue("id")
	view, e := h.oauth.UpdateClient(ctx, clientID, in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	action := audit.ActionOAuthClientUpdated
	if in.RotateSecret {
		action = audit.ActionOAuthClientRotated
	}
	h.recordAudit(ctx, sess.PrincipalID, action, "oauth_client", view.ClientID, audit.OutcomeSuccess, map[string]any{
		"client_name":        view.ClientName,
		"redirect_hosts":     view.RedirectHosts,
		"scope":              view.Scope,
		"is_trusted_console": view.IsTrustedConsole,
		"rotate_secret":      in.RotateSecret,
	}, h.svc.BucketIP(r))
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleClientDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	ctx := r.Context()
	clientID := r.PathValue("id")
	if e := h.oauth.DeleteClient(ctx, clientID); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionOAuthClientDeleted, "oauth_client", clientID, audit.OutcomeSuccess, nil, h.svc.BucketIP(r))
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"client_id": clientID, "status": "deleted"})
}
