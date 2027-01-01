package consoleentry

import (
	"encoding/json"
	"net/http"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/principals"
)

func queryBool(r *http.Request, key string) bool {
	switch r.URL.Query().Get(key) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// ---------------------------------------------------------------- principals

func (h *handler) handlePrincipalsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	q := r.URL.Query()
	views, e := h.principals.List(r.Context(), q.Get("kind"), q.Get("status"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handlePrincipalCreate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in principals.CreateInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	ctx := r.Context()
	view, e := h.principals.Create(ctx, in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionPrincipalCreated, "principal", view.ID, audit.OutcomeSuccess, map[string]any{
		"kind":             view.Kind,
		"name":             view.Name,
		"is_console_admin": view.IsConsoleAdmin,
		"wake_policy":      view.WakePolicy,
	}, h.svc.BucketIP(r))
	httpapi.WriteJSON(w, http.StatusCreated, view)
}

func (h *handler) handlePrincipalGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.principals.Get(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handlePrincipalUpdate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in principals.UpdateInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	view, e := h.principals.Update(ctx, id, in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionPrincipalUpdated, "principal", view.ID, audit.OutcomeSuccess, map[string]any{
		"name":             view.Name,
		"status":           view.Status,
		"is_console_admin": view.IsConsoleAdmin,
		"wake_policy":      view.WakePolicy,
	}, h.svc.BucketIP(r))
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handlePrincipalDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	ctx := r.Context()
	id := r.PathValue("id")
	if e := h.principals.Delete(ctx, id); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionPrincipalDeleted, "principal", id, audit.OutcomeSuccess, nil, h.svc.BucketIP(r))
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}

func (h *handler) handlePrincipalNotify(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	view, e := h.principals.SetNotify(ctx, id, json.RawMessage(body))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionPrincipalNotifySet, "principal", view.ID, audit.OutcomeSuccess, nil, h.svc.BucketIP(r))
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handlePrincipalWake(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in struct {
		WakePolicy string          `json:"wake_policy"`
		WakeConfig json.RawMessage `json:"wake_config,omitempty"`
	}
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	// Reusable reauth scope principals.wake (300 second TTL).
	if f := h.svc.CheckReauth(ctx, sess, r.Header.Get(consoleauth.ReauthHeaderName), consoleauth.ScopePrincipalsWake, ""); f != nil {
		writeFault(w, f)
		return
	}
	view, e := h.principals.SetWake(ctx, id, in.WakePolicy, in.WakeConfig)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionPrincipalWakeSet, "principal", view.ID, audit.OutcomeSuccess, map[string]any{
		"wake_policy": view.WakePolicy,
	}, h.svc.BucketIP(r))
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- grants

func (h *handler) handlePrincipalGrantsGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.principals.GetGrants(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("ETag", view.ETag)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handlePrincipalGrantsPut(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in struct {
		Rules json.RawMessage `json:"rules"`
	}
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	// Reusable reauth scope grants.write (300 second TTL).
	if f := h.svc.CheckReauth(ctx, sess, r.Header.Get(consoleauth.ReauthHeaderName), consoleauth.ScopeGrantsWrite, ""); f != nil {
		writeFault(w, f)
		return
	}
	view, e := h.principals.PutGrants(ctx, id, r.Header.Get("If-Match"), in.Rules, sess.PrincipalID)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionPrincipalGrantsSet, "principal", id, audit.OutcomeSuccess, map[string]any{
		"version": view.Version,
		"etag":    view.ETag,
	}, h.svc.BucketIP(r))
	w.Header().Set("ETag", view.ETag)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- revoke-all / tokens / sessions

func (h *handler) handlePrincipalRevokeAll(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	ctx := r.Context()
	id := r.PathValue("id")
	tokens, sessions, e := h.principals.RevokeAll(ctx, id)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionPrincipalRevokeAll, "principal", id, audit.OutcomeSuccess, map[string]any{
		"tokens_revoked":   tokens,
		"sessions_revoked": sessions,
	}, h.svc.BucketIP(r))
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{
		"principal_id": id, "tokens_revoked": tokens, "sessions_revoked": sessions,
	})
}

func (h *handler) handlePrincipalTokensList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.principals.ListTokens(r.Context(), r.PathValue("id"), r.URL.Query().Get("audience"), queryBool(r, "active"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handlePrincipalTokenIssue(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in principals.TokenIssueInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	issued, e := h.principals.IssueToken(ctx, id, in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	// The plaintext token never reaches the audit log.
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionPrincipalTokenIssued, "token", issued.ID, audit.OutcomeSuccess, map[string]any{
		"principal_id": id,
		"audience":     issued.Audience,
		"token_type":   issued.TokenType,
		"scope":        issued.Scope,
		"expires_at":   issued.ExpiresAt,
	}, h.svc.BucketIP(r))
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusCreated, issued)
}

func (h *handler) handlePrincipalTokenDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	ctx := r.Context()
	id := r.PathValue("id")
	tid := r.PathValue("tid")
	if e := h.principals.RevokeToken(ctx, id, tid, "console_revoke"); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionPrincipalTokenRevoked, "token", tid, audit.OutcomeSuccess, map[string]any{
		"principal_id": id,
	}, h.svc.BucketIP(r))
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"token_id": tid, "revoked": true})
}

func (h *handler) handleTokensList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	principalID := r.URL.Query().Get("principal_id")
	audience := r.URL.Query().Get("audience")
	activeOnly := queryBool(r, "active")
	var views any
	var e *errors.Error
	if principalID != "" {
		views, e = h.principals.ListTokens(r.Context(), principalID, audience, activeOnly)
	} else {
		views, e = h.principals.ListAllTokens(r.Context(), audience, activeOnly)
	}
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleSessionsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.principals.ListSessions(r.Context(), r.URL.Query().Get("principal_id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleSessionDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	ctx := r.Context()
	id := r.PathValue("id")
	if e := h.principals.RevokeSession(ctx, id, "console_revoke"); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionConsoleSessionRevoked, "console_session", id, audit.OutcomeSuccess, nil, h.svc.BucketIP(r))
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"session_id": id, "revoked": true})
}
