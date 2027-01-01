package consoleentry

import (
	"net/http"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// PR-11 Console routes for stops, guardrails, settings, features and
// mcp-aliases (spec §2.4 安全・設定).
const (
	PathStops         = "/console/v0/stops"
	PathStop          = "/console/v0/stops/{id}"
	PathGuardrails    = "/console/v0/guardrails"
	PathGuardrailRule = "/console/v0/guardrails/rules"
	PathGuardrailByID = "/console/v0/guardrails/rules/{rid}"
	PathSettings      = "/console/v0/settings"
	PathFeatures      = "/console/v0/features"
	PathMCPAliases    = "/console/v0/mcp-aliases"
	PathMCPAlias      = "/console/v0/mcp-aliases/{id}"
)

func (h *handler) requireReauth(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo, scope, targetID string) bool {
	if f := h.svc.CheckReauth(r.Context(), sess, r.Header.Get(consoleauth.ReauthHeaderName), scope, targetID); f != nil {
		writeFault(w, f)
		return false
	}
	return true
}

// ---------------------------------------------------------------- stops

func (h *handler) handleStopsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListStops(r.Context(), queryBool(r, "all"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleStopCreate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in core.StopInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	views, e := h.core.CreateStop(r.Context(), h.ownerActor(r, sess), in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, views)
}

func (h *handler) handleStopRelease(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	id := r.PathValue("id")
	// Single-use reauth scope stops.release bound to the stop id: a missing,
	// reused or mismatched token is 403 CO_AUT202.
	if !h.requireReauth(w, r, sess, consoleauth.ScopeStopsRelease, id) {
		return
	}
	view, e := h.core.ReleaseStop(r.Context(), h.ownerActor(r, sess), id)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- guardrails

func (h *handler) handleGuardrailsGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetGuardrails(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("ETag", view.ETag)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleGuardrailsPut(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	if !h.requireReauth(w, r, sess, consoleauth.ScopeGuardrailsWrite, "") {
		return
	}
	view, e := h.core.PutGuardrails(r.Context(), h.ownerActor(r, sess), r.Header.Get("If-Match"), body)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("ETag", view.ETag)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleGuardrailRuleCreate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in core.GuardrailRuleInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	if !h.requireReauth(w, r, sess, consoleauth.ScopeGuardrailsWrite, "") {
		return
	}
	view, e := h.core.CreateGuardrailRule(r.Context(), h.ownerActor(r, sess), in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, view)
}

func (h *handler) handleGuardrailRuleUpdate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in core.GuardrailRuleInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	if !h.requireReauth(w, r, sess, consoleauth.ScopeGuardrailsWrite, "") {
		return
	}
	view, e := h.core.UpdateGuardrailRule(r.Context(), h.ownerActor(r, sess), r.PathValue("rid"), in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleGuardrailRuleDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	if !h.requireReauth(w, r, sess, consoleauth.ScopeGuardrailsWrite, "") {
		return
	}
	id := r.PathValue("rid")
	if e := h.core.DeleteGuardrailRule(r.Context(), h.ownerActor(r, sess), id); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}

// ---------------------------------------------------------------- settings

func (h *handler) handleSettingsGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetSettings(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("ETag", view.ETag)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleSettingsPut(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	if !h.requireReauth(w, r, sess, consoleauth.ScopeSettingsWrite, "") {
		return
	}
	view, e := h.core.PutSettings(r.Context(), h.ownerActor(r, sess), r.Header.Get("If-Match"), body)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("ETag", view.ETag)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- features

func (h *handler) handleFeaturesGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetFeatures(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("ETag", view.ETag)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleFeaturesPut(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	if !h.requireReauth(w, r, sess, consoleauth.ScopeFeaturesWrite, "") {
		return
	}
	view, e := h.core.PutFeatures(r.Context(), h.ownerActor(r, sess), r.Header.Get("If-Match"), body)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("ETag", view.ETag)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- mcp aliases

func (h *handler) handleMCPAliasesList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetMCPAliases(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("ETag", view.ETag)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleMCPAliasCreate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in core.MCPAliasInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	if !h.requireReauth(w, r, sess, consoleauth.ScopeMCPAliasesWrite, "") {
		return
	}
	al, e := h.core.CreateMCPAlias(r.Context(), h.ownerActor(r, sess), in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, al)
}

func (h *handler) handleMCPAliasDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	if !h.requireReauth(w, r, sess, consoleauth.ScopeMCPAliasesWrite, "") {
		return
	}
	id := r.PathValue("id")
	if e := h.core.DeleteMCPAlias(r.Context(), h.ownerActor(r, sess), id); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}
