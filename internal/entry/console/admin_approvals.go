package consoleentry

import (
	"net/http"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// PR-11 Console routes for approvals, guides and guide proposals
// (spec §2.4 承認・ガイド).
const (
	PathApprovals           = "/console/v0/approvals"
	PathApproval            = "/console/v0/approvals/{id}"
	PathApprovalDecision    = "/console/v0/approvals/{id}/decision"
	PathGuideProposals      = "/console/v0/guides/proposals"
	PathGuideProposal       = "/console/v0/guides/proposals/{id}"
	PathGuideProposalDecide = "/console/v0/guides/proposals/{id}/decision"
	PathGuides              = "/console/v0/guides"
	PathGuide               = "/console/v0/guides/{id}"
)

// ---------------------------------------------------------------- approvals

func (h *handler) handleApprovalsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListApprovals(r.Context(), r.URL.Query().Get("status"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleApprovalGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetApproval(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleApprovalDecision(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason,omitempty"`
	}
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	approve := false
	switch in.Decision {
	case "approve":
		approve = true
	case "deny":
	default:
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "decision must be approve or deny"))
		return
	}
	view, e := h.core.DecideApproval(r.Context(), h.ownerActor(r, sess), r.PathValue("id"), approve, in.Reason)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- guides

func (h *handler) handleGuideProposalsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListGuideProposals(r.Context(), r.URL.Query().Get("status"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleGuideProposalGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetGuideProposal(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleGuideProposalDecision(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in struct {
		Decision string `json:"decision"`
	}
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	accept := false
	switch in.Decision {
	case "accept":
		accept = true
	case "reject":
	default:
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "decision must be accept or reject"))
		return
	}
	view, e := h.core.DecideGuideProposal(r.Context(), h.ownerActor(r, sess), r.PathValue("id"), accept)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleGuidesList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListGuides(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleGuideGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetGuide(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleGuideCreate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in core.GuideInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	view, e := h.core.CreateGuide(r.Context(), h.ownerActor(r, sess), in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, view)
}

func (h *handler) handleGuideUpdate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in core.GuideInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	view, e := h.core.UpdateGuide(r.Context(), h.ownerActor(r, sess), r.PathValue("id"), in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleGuideDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	id := r.PathValue("id")
	if e := h.core.DeleteGuide(r.Context(), h.ownerActor(r, sess), id); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}
