package consoleentry

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// Console routes for the 監査・ログ area (spec §2.4):
//
//	GET  /console/v0/audit                  audit_logs search (filters + cursor paging)
//	GET  /console/v0/audit/action-types     registered audit action types
//	GET  /console/v0/logs                   merged job/node system logs
//	GET  /console/v0/activity               AI activity list (audit actor_type=ai)
//	GET  /console/v0/activity/{id}          AI activity detail + review history
//	POST /console/v0/activity/{id}/review   append a review (audited)
//
// All six routes require the Console session cookie (401 CO_AUT205 without,
// 403 CO_AUT201 for Bearer tokens); the POST also passes the CSRF/Origin
// check (403 CO_AUT203) inside withAuth when it uses the Cookie session. None
// of these routes is in the reauth-required list of §2.4, so no
// X-Suzume-Reauth token is required.
const (
	PathAudit            = "/console/v0/audit"
	PathAuditActionTypes = "/console/v0/audit/action-types"
	PathLogs             = "/console/v0/logs"
	PathActivity         = "/console/v0/activity"
	PathActivityByID     = "/console/v0/activity/{id}"
	PathActivityReview   = "/console/v0/activity/{id}/review"
)

const (
	auditMaxLimit = 500
	logsMaxLimit  = 500
)

// parseOptionalNonNegativeInt64 parses an optional query integer; an empty
// value means "not set" (0) and a non-integer or negative value is rejected.
func parseOptionalNonNegativeInt64(raw string) (int64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// parseAuditLimit accepts an optional integer 1..500 (empty means default).
func parseAuditLimit(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > auditMaxLimit {
		return 0, false
	}
	return n, true
}

// parseClampedLogsLimit accepts an optional positive integer and clamps
// values above 500 down to 500.
func parseClampedLogsLimit(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, false
	}
	if n > logsMaxLimit {
		n = logsMaxLimit
	}
	return n, true
}

// ---------------------------------------------------------------- audit

func (h *handler) handleAuditList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	q := r.URL.Query()
	p := core.AuditSearchParams{
		ActorType:  strings.TrimSpace(q.Get("actor_type")),
		ActorID:    strings.TrimSpace(q.Get("actor_id")),
		Action:     strings.TrimSpace(q.Get("action")),
		TargetType: strings.TrimSpace(q.Get("target_type")),
		TargetID:   strings.TrimSpace(q.Get("target_id")),
		Outcome:    strings.TrimSpace(q.Get("outcome")),
		RequestID:  strings.TrimSpace(q.Get("request_id")),
	}
	var ok bool
	if p.Since, ok = parseOptionalNonNegativeInt64(q.Get("since")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "since must be a non-negative integer"))
		return
	}
	if p.Until, ok = parseOptionalNonNegativeInt64(q.Get("until")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "until must be a non-negative integer"))
		return
	}
	if p.BeforeID, ok = parseOptionalNonNegativeInt64(q.Get("before_id")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "before_id must be a non-negative integer"))
		return
	}
	if p.Limit, ok = parseAuditLimit(q.Get("limit")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "limit must be an integer 1..500"))
		return
	}
	res, e := h.core.SearchAudit(r.Context(), p)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) handleAuditActionTypes(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	types := audit.RegisteredActions()
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{
		"action_types": types,
		"count":        len(types),
	})
}

// ---------------------------------------------------------------- logs

func (h *handler) handleLogsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	q := r.URL.Query()
	p := core.SystemLogQuery{
		Source: strings.TrimSpace(q.Get("source")),
		NodeID: strings.TrimSpace(q.Get("node_id")),
		JobID:  strings.TrimSpace(q.Get("job_id")),
	}
	var ok bool
	if p.Since, ok = parseOptionalNonNegativeInt64(q.Get("since")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "since must be a non-negative integer"))
		return
	}
	if p.Until, ok = parseOptionalNonNegativeInt64(q.Get("until")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "until must be a non-negative integer"))
		return
	}
	if p.Limit, ok = parseClampedLogsLimit(q.Get("limit")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "limit must be a positive integer"))
		return
	}
	res, e := h.core.ListSystemLogs(r.Context(), p)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, res)
}

// ---------------------------------------------------------------- activity

func (h *handler) handleActivityList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	q := r.URL.Query()
	p := core.ActivityListParams{
		ActorID: strings.TrimSpace(q.Get("actor_id")),
		Action:  strings.TrimSpace(q.Get("action")),
		Outcome: strings.TrimSpace(q.Get("outcome")),
	}
	var ok bool
	if p.Since, ok = parseOptionalNonNegativeInt64(q.Get("since")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "since must be a non-negative integer"))
		return
	}
	if p.Until, ok = parseOptionalNonNegativeInt64(q.Get("until")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "until must be a non-negative integer"))
		return
	}
	if p.BeforeID, ok = parseOptionalNonNegativeInt64(q.Get("before_id")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "before_id must be a non-negative integer"))
		return
	}
	if p.Limit, ok = parseAuditLimit(q.Get("limit")); !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "limit must be an integer 1..500"))
		return
	}
	res, e := h.core.ListActivity(r.Context(), p)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) handleActivityGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetActivity(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleActivityReview(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	var in struct {
		Decision string `json:"decision"`
		Note     string `json:"note,omitempty"`
	}
	if err := decodeJSON(body, &in); err != nil {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ101", "request body is not valid JSON"))
		return
	}
	view, e := h.core.ReviewActivity(r.Context(), h.ownerActor(r, sess), r.PathValue("id"),
		core.ActivityReviewInput{Decision: in.Decision, Note: in.Note})
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, view)
}
