package consoleentry

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// PR-12 Console routes for the job queue (plan §3 PR-12): listing, detail and
// cancellation. Approvals keep the PR-11 /console/v0/approvals* routes; a
// decision on a job approval is synced with the bound job by the core use
// case.
const (
	PathJobs      = "/console/v0/jobs"
	PathJob       = "/console/v0/jobs/{id}"
	PathJobCancel = "/console/v0/jobs/{id}/cancel"
)

func (h *handler) handleJobsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	q := r.URL.Query()
	limit := 100
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 500 {
			writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "limit must be an integer 1..500"))
			return
		}
		limit = n
	}
	views, e := h.core.ListJobs(r.Context(), strings.TrimSpace(q.Get("state")), strings.TrimSpace(q.Get("node_id")),
		strings.TrimSpace(q.Get("principal_id")), limit)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"jobs": views})
}

func (h *handler) handleJobGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetJob(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleJobCancel(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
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
	view, e := h.core.CancelJob(r.Context(), h.ownerActor(r, sess), r.PathValue("id"), in.Reason)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}
