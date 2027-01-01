package consoleentry

import (
	"net/http"
	"strings"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/principals"
)

// PR-15 Console API for read-only WebDAV (/dav/) app passwords: minimal
// issue / list / revoke endpoints over the scope-limited static_bearer
// principal tokens with audience "dav" and scope "dav.read".
const (
	PathDAVAppPasswords = "/console/v0/dav/app-passwords"
	PathDAVAppPassword  = "/console/v0/dav/app-passwords/{id}"
)

func (h *handler) handleDAVAppPasswordsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	principalID := strings.TrimSpace(r.URL.Query().Get("principal_id"))
	views, e := h.principals.ListDAVAppPasswords(r.Context(), principalID)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"app_passwords": views})
}

func (h *handler) handleDAVAppPasswordIssue(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, true)
	if !ok {
		return
	}
	var in principals.DAVAppPasswordIssueInput
	if len(body) > 0 {
		if err := decodeJSON(body, &in); err != nil {
			writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
			return
		}
	}
	if strings.TrimSpace(in.PrincipalID) == "" {
		in.PrincipalID = sess.PrincipalID
	}
	ctx := r.Context()
	issued, e := h.principals.IssueDAVAppPassword(ctx, in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	// The plaintext password never reaches the audit log.
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionDAVAppPasswordIssued, "token", issued.ID, audit.OutcomeSuccess, map[string]any{
		"principal_id": issued.PrincipalID,
		"audience":     issued.Audience,
		"scope":        issued.Scope,
		"label":        issued.Label,
		"expires_at":   issued.ExpiresAt,
	}, h.svc.BucketIP(r))
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusCreated, issued)
}

func (h *handler) handleDAVAppPasswordRevoke(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	ctx := r.Context()
	id := r.PathValue("id")
	view, e := h.principals.RevokeDAVAppPassword(ctx, id)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	h.recordAudit(ctx, sess.PrincipalID, audit.ActionDAVAppPasswordRevoked, "token", id, audit.OutcomeSuccess, map[string]any{
		"principal_id": view.PrincipalID,
	}, h.svc.BucketIP(r))
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, view)
}
