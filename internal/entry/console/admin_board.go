package consoleentry

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// PR-14 Console routes: mail, board threads/posts, the Board schema update
// (schema.changed emission) and the simple overview/dashboard/badges
// aggregations (spec §2.4 監視・SSE / 連絡・掲示板).
const (
	PathConsoleEvents  = "/console/v0/events"
	PathConsoleMail    = "/console/v0/mail"
	PathConsoleMessage = "/console/v0/mail/{id}"
	PathBoardThreads   = "/console/v0/board/threads"
	PathBoardThread    = "/console/v0/board/threads/{id}"
	PathBoardPost      = "/console/v0/board/posts/{id}"
	PathBoardSchema    = "/console/v0/board/schema"
	PathOverview       = "/console/v0/overview"
	PathDashboard      = "/console/v0/dashboard"
	PathBadges         = "/console/v0/badges"
)

func parseConsoleLimit(r *http.Request) (int, bool) {
	q := r.URL.Query()
	raw, present := q["limit"]
	if !present {
		return 0, true
	}
	s := ""
	if len(raw) > 0 {
		s = strings.TrimSpace(raw[0])
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 200 {
		return 0, false
	}
	return n, true
}

// ---------------------------------------------------------------- mail

func (h *handler) handleConsoleMailList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	limit, ok := parseConsoleLimit(r)
	if !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "limit must be an integer 1..200"))
		return
	}
	msgs, e := h.core.ConsoleMailList(r.Context(), limit)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (h *handler) handleConsoleMailGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	m, e := h.core.ConsoleMailGet(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, m)
}

func (h *handler) handleConsoleMailDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	id := r.PathValue("id")
	if e := h.core.ConsoleMailDelete(r.Context(), h.ownerActor(r, sess), id); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}

// ---------------------------------------------------------------- board

func (h *handler) handleBoardThreadsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	limit, ok := parseConsoleLimit(r)
	if !ok {
		writeFault(w, consoleauth.FaultFromCode("SV_REQ102", "limit must be an integer 1..200"))
		return
	}
	threads, e := h.core.ConsoleThreadsList(r.Context(), limit)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"threads": threads})
}

func (h *handler) handleBoardThreadGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	d, e := h.core.ConsoleThreadGet(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, d)
}

func (h *handler) handleBoardThreadUpdate(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	t, e := h.core.ConsoleThreadUpdate(r.Context(), h.ownerActor(r, sess), r.PathValue("id"), body)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, t)
}

func (h *handler) handleBoardThreadDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	id := r.PathValue("id")
	if e := h.core.ConsoleThreadDelete(r.Context(), h.ownerActor(r, sess), id); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}

func (h *handler) handleBoardPostDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	id := r.PathValue("id")
	if e := h.core.ConsolePostDelete(r.Context(), h.ownerActor(r, sess), id); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}

// handleBoardSchemaGet returns the current Board schema (polling surface).
func (h *handler) handleBoardSchemaGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.ConsoleBoardSchema(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set(httpapi.BoardSchemaVersionHeader, view.SchemaVersion)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// handleBoardSchemaPut bumps the Board schema version and emits exactly one
// schema.changed event (facts only). It requires the reusable settings.write
// reauth scope (same class as PUT /console/v0/settings).
func (h *handler) handleBoardSchemaPut(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	body, ok := readJSONBody(w, r, false)
	if !ok {
		return
	}
	if !h.requireReauth(w, r, sess, consoleauth.ScopeSettingsWrite, "") {
		return
	}
	view, e := h.core.ConsoleUpdateBoardSchema(r.Context(), h.ownerActor(r, sess), body)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set(httpapi.BoardSchemaVersionHeader, view.SchemaVersion)
	httpapi.WriteJSON(w, http.StatusOK, view)
}

// ---------------------------------------------------------------- overview / dashboard / badges

func (h *handler) handleOverview(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	ov, e := h.core.ConsoleOverview(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, ov)
}

func (h *handler) handleDashboard(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	d, e := h.core.ConsoleDashboard(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, d)
}

func (h *handler) handleBadges(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	b, e := h.core.ConsoleBadges(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, b)
}
