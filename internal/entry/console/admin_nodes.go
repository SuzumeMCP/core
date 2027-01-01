package consoleentry

import (
	"net/http"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// PR-11 Console routes for node groups, pairings, node requests, nodes,
// node manifests and signs (spec §2.4 Node グループ・Node (SNP)・表札管理).
const (
	PathNodeGroups          = "/console/v0/node-groups"
	PathNodeGroup           = "/console/v0/node-groups/{gid}"
	PathNodeGroupStop       = "/console/v0/node-groups/{gid}/stop"
	PathNodePairings        = "/console/v0/nodes/pairings"
	PathNodePairingDecision = "/console/v0/nodes/pairings/{id}/decision"
	PathNodeRequests        = "/console/v0/nodes/requests"
	PathNodeRequestDecision = "/console/v0/nodes/requests/{id}/decision"
	PathNodes               = "/console/v0/nodes"
	PathNode                = "/console/v0/nodes/{id}"
	PathNodeGroupAssign     = "/console/v0/nodes/{id}/group"
	PathNodeManifest        = "/console/v0/nodes/{id}/manifest"
	PathNodeManifestOp      = "/console/v0/nodes/{id}/manifest/operations/{op}"
	PathNodeManifestDoc     = "/console/v0/nodes/{id}/manifest/docs/{doc}"
	PathSigns               = "/console/v0/signs"
	PathSign                = "/console/v0/signs/{node_id}"
)

// ---------------------------------------------------------------- node groups

func (h *handler) handleNodeGroupsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListNodeGroups(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleNodeGroupCreate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	view, e := h.core.CreateNodeGroup(r.Context(), h.ownerActor(r, sess), in.Name)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, view)
}

func (h *handler) handleNodeGroupUpdate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	view, e := h.core.UpdateNodeGroup(r.Context(), h.ownerActor(r, sess), r.PathValue("gid"), in.Name)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleNodeGroupDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	gid := r.PathValue("gid")
	if e := h.core.DeleteNodeGroup(r.Context(), h.ownerActor(r, sess), gid); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": gid, "status": "deleted"})
}

func (h *handler) handleNodeGroupStop(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, true)
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason,omitempty"`
	}
	if len(body) > 0 {
		if err := decodeJSON(body, &in); err != nil {
			writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
			return
		}
	}
	view, e := h.core.StopNodeGroup(r.Context(), h.ownerActor(r, sess), r.PathValue("gid"), in.Reason)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusCreated, view)
}

// ---------------------------------------------------------------- pairings

func (h *handler) handlePairingsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListPairings(r.Context(), r.URL.Query().Get("status"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handlePairingDecision(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Code     string `json:"code,omitempty"`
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
	view, e := h.core.DecidePairing(r.Context(), h.ownerActor(r, sess), r.PathValue("id"), approve, in.Code)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- node requests

func (h *handler) handleNodeRequestsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListNodeRequests(r.Context(), r.URL.Query().Get("status"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleNodeRequestDecision(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in core.NodeRequestDecision
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	view, e := h.core.DecideNodeRequest(r.Context(), h.ownerActor(r, sess), r.PathValue("id"), in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- nodes

func (h *handler) handleNodesList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListNodes(r.Context(), r.URL.Query().Get("group_id"), queryBool(r, "all"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleNodeGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetNode(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleNodeDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	id := r.PathValue("id")
	// Reusable reauth scope nodes.revoke (300 second TTL).
	if !h.requireReauth(w, r, sess, consoleauth.ScopeNodesRevoke, "") {
		return
	}
	reason := r.URL.Query().Get("reason")
	if e := h.core.RevokeNode(r.Context(), h.ownerActor(r, sess), id, reason); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"node_id": id, "status": "revoked"})
}

func (h *handler) handleNodeGroupAssign(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in struct {
		GroupID string `json:"group_id"`
	}
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	view, e := h.core.SetNodeGroup(r.Context(), h.ownerActor(r, sess), r.PathValue("id"), in.GroupID)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- manifest

func (h *handler) handleNodeManifestGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetNodeManifest(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleNodeManifestOperationPut(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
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
	case "reject":
	default:
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "decision must be approve or reject"))
		return
	}
	// Reusable reauth scope manifest.approve (300 second TTL).
	if !h.requireReauth(w, r, sess, consoleauth.ScopeManifestApprove, "") {
		return
	}
	view, e := h.core.ApproveNodeOperation(r.Context(), h.ownerActor(r, sess), r.PathValue("id"), r.PathValue("op"), approve, in.Reason)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleNodeManifestDocPut(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, true)
	if !ok {
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Hash     string `json:"hash,omitempty"`
	}
	if len(body) > 0 {
		if err := decodeJSON(body, &in); err != nil {
			writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
			return
		}
	}
	approve := false
	switch in.Decision {
	case "approve":
		approve = true
	case "reject":
	default:
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "decision must be approve or reject"))
		return
	}
	if !h.requireReauth(w, r, sess, consoleauth.ScopeManifestApprove, "") {
		return
	}
	view, e := h.core.ApproveNodeDoc(r.Context(), h.ownerActor(r, sess), r.PathValue("id"), r.PathValue("doc"), in.Hash, approve)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- signs

func (h *handler) handleSignsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListSigns(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, views)
}

func (h *handler) handleSignSet(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in core.SignInput
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	view, e := h.core.SetSign(r.Context(), h.ownerActor(r, sess), r.PathValue("node_id"), in)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleSignClear(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	view, e := h.core.ClearSign(r.Context(), h.ownerActor(r, sess), r.PathValue("node_id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}
