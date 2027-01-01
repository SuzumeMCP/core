package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/SuzumeMCP/server/internal/errors"
)

// ContentTypeJSON is the Content-Type of every JSON response written by the
// HTTP shell (same value as errors.WriteHTTP).
const ContentTypeJSON = "application/json; charset=utf-8"

// WriteJSON writes status and v as a JSON response body with
// Content-Type: application/json; charset=utf-8. HTML escaping is disabled so
// the body matches the golden JSON documents byte for byte; a single trailing
// newline is appended. A marshaling failure falls back to 500 SV_SYS902.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	if w == nil {
		return
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		errors.WriteHTTP(w, errors.New("SV_SYS902"))
		return
	}
	if status < 100 || status > 599 {
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", ContentTypeJSON)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// WriteRawJSON writes already-encoded JSON bytes verbatim with Content-Type
// application/json; charset=utf-8. It is used for the embedded error catalogs
// and profile manifests so the served bytes are identical to the embedded
// golden files.
func WriteRawJSON(w http.ResponseWriter, status int, data []byte) {
	if w == nil {
		return
	}
	w.Header().Set("Content-Type", ContentTypeJSON)
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// WriteError writes e as a catalog JSON HTTP error response (see
// errors.WriteHTTP). A nil e becomes 500 SV_SYS902.
func WriteError(w http.ResponseWriter, e *errors.Error) {
	errors.WriteHTTP(w, e)
}

// WriteCode writes a fresh error built from the catalog code.
func WriteCode(w http.ResponseWriter, code string) {
	errors.WriteHTTP(w, errors.New(code))
}

// WriteNotFound answers 404 SV_REQ301 (undefined route or resource).
func WriteNotFound(w http.ResponseWriter) {
	errors.WriteHTTP(w, errors.New("SV_REQ301"))
}

// WriteMethodNotAllowed answers 405 SV_REQ302 with the Allow header listing
// the methods the route accepts.
func WriteMethodNotAllowed(w http.ResponseWriter, allow []string) {
	w.Header().Set("Allow", joinAllow(allow))
	errors.WriteHTTP(w, errors.New("SV_REQ302"))
}
