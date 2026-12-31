package discovery

import (
	"net/http"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
)

// handleProfileManifest serves GET /profiles/{id}/profile.json for id in
// mcp|console|api|board. The body is the embedded golden manifest served
// verbatim (byte-identical to docs/structured/profiles/{id}.json). Any other
// id — including path tricks — is 404 SV_REQ301.
func (d *discovery) handleProfileManifest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	data, ok := ManifestJSON(id)
	if !ok {
		httpapi.WriteNotFound(w)
		return
	}
	httpapi.WriteRawJSON(w, http.StatusOK, data)
}

// handleProfileErrors serves GET /profiles/{id}/errors.json for
// id in mcp|console|api|board from the PR-04 embedded public catalogues
// (errors.PublicJSON("profiles/<id>/errors.json")). The bytes are identical to
// the embedded file. Any other id is 404 SV_REQ301.
func (d *discovery) handleProfileErrors(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !IsProfileID(id) {
		httpapi.WriteNotFound(w)
		return
	}
	data, ok := errors.PublicJSON("profiles/" + id + "/errors.json")
	if !ok {
		httpapi.WriteNotFound(w)
		return
	}
	httpapi.WriteRawJSON(w, http.StatusOK, data)
}

// handleErrorCatalog serves one server-wide error catalogue from the PR-04
// embedded public catalogues (errors/np.json = 55 codes, errors/sv.json = 58
// codes), byte-identical to the embedded file.
func (d *discovery) handleErrorCatalog(publicPath string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, ok := errors.PublicJSON(publicPath)
		if !ok {
			httpapi.WriteNotFound(w)
			return
		}
		httpapi.WriteRawJSON(w, http.StatusOK, data)
	}
}
