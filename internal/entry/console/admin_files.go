package consoleentry

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// PR-13 Console routes for files, share links and upload sessions
// (plan §3 PR-13).
const (
	PathFileStats    = "/console/v0/files/stats"
	PathFiles        = "/console/v0/files"
	PathFile         = "/console/v0/files/{id}"
	PathFileVersions = "/console/v0/files/{id}/versions"
	PathFileRestore  = "/console/v0/files/{id}/restore"
	PathShares       = "/console/v0/shares"
	PathShare        = "/console/v0/shares/{id}"
	PathUploads      = "/console/v0/uploads"
	PathUpload       = "/console/v0/uploads/{id}"
)

func (h *handler) handleFileStats(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	stats, e := h.core.FileStats(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, stats)
}

func (h *handler) handleFilesList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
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
	views, e := h.core.ListFiles(r.Context(), strings.TrimSpace(q.Get("folder")), queryBool(r, "include_deleted"), limit)
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"files": views})
}

func (h *handler) handleFileGet(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	view, e := h.core.GetFile(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleFileVersions(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.FileVersions(r.Context(), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"versions": views})
}

func (h *handler) handleFileRestore(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	// Optional body (currently ignored) is accepted for forward compatibility.
	if _, ok := readJSONBody(w, r, true); !ok {
		return
	}
	view, e := h.core.RestoreFile(r.Context(), h.ownerActor(r, sess), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleFileDelete(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	id := r.PathValue("id")
	// reauth scope files.force_delete (reusable within its 300 second TTL).
	if !h.requireReauth(w, r, sess, consoleauth.ScopeFilesForceDelete, "") {
		return
	}
	if e := h.core.DeleteFile(r.Context(), h.ownerActor(r, sess), id); e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"id": id, "status": "deleted"})
}

func (h *handler) handleSharesList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListShares(r.Context())
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"shares": views})
}

func (h *handler) handleShareRevoke(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	view, e := h.core.RevokeShare(r.Context(), h.ownerActor(r, sess), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}

func (h *handler) handleUploadsList(w http.ResponseWriter, r *http.Request, _ *consoleauth.SessionInfo) {
	views, e := h.core.ListUploads(r.Context(), strings.TrimSpace(r.URL.Query().Get("status")))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"uploads": views})
}

func (h *handler) handleUploadAbort(w http.ResponseWriter, r *http.Request, sess *consoleauth.SessionInfo) {
	view, e := h.core.AbortUpload(r.Context(), h.ownerActor(r, sess), r.PathValue("id"))
	if e != nil {
		writeAPIError(w, e, 0)
		return
	}
	httpapi.WriteJSON(w, http.StatusOK, view)
}
