package consoleentry

import (
	"net/http"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// PR-E4 Console routes for the screenshot (画面ログ) area (spec §2.4 監査・ログ):
//
//	GET    /console/v0/screenshots        list stored screenshots (newest first)
//	GET    /console/v0/screenshots/{id}   screenshot detail + image (base64)
//	DELETE /console/v0/screenshots/{id}   immediate delete (reauth screenshots.delete, audit mandatory)
const (
	PathScreenshots = "/console/v0/screenshots"
	PathScreenshot  = "/console/v0/screenshots/{id}"
)

func (h *handler) handleScreenshotsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListScreenshots(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"screenshots": views})
}

func (h *handler) handleScreenshotGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	d, e := h.core.GetScreenshot(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusOK, d)
}

func (h *handler) handleScreenshotDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	id := r.PathValue("id")
	// reauth scope screenshots.delete (reusable within its 300 second TTL):
	// a missing or different-scope token is 403 CO_AUT202.
	if !h.requireReauth(w, r, sess, consoleauth.ScopeScreenshotsDelete, "") {
		return
	}
	if e := h.core.DeleteScreenshot(r.Context(), h.ownerActor(r, sess), id); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}
