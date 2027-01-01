package oauthentry

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
)

// handleRegister serves POST /register (RFC 7591 dynamic client registration,
// deprecated compatibility mode). Errors are JSON documents carrying the
// RFC 6749 error field plus the SuzumeMCP catalog code.
func (h *handler) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !h.allowRate(w, r, h.limReg, "register") {
		return
	}
	// dcr_mode=disabled rejects every registration before reading the body.
	if h.svc.DCRMode() == "disabled" {
		writeRFCError(w, errors.New("SV_OAU203").WithDetail("dynamic client registration is disabled (oauth.dcr_mode=disabled)"), 0)
		return
	}
	if !isJSONContentType(r) {
		writeRFCError(w, errors.New("SV_REQ103").WithDetail("Content-Type must be application/json"), http.StatusUnsupportedMediaType)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	var req oauth.DCRRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		if isMaxBytesError(err) {
			writeRFCError(w, errors.New("SV_REQ501"), http.StatusRequestEntityTooLarge)
			return
		}
		writeRFCError(w, errors.New("SV_REQ101").WithDetail("request body is not valid JSON"), http.StatusBadRequest)
		return
	}

	token, tokenPresent, wellFormed := bearerToken(r)
	if !wellFormed && h.svc.DCRMode() == "initial_access_token" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeRFCError(w, errors.New("SV_OAU201").WithDetail("initial access token is malformed"), http.StatusUnauthorized)
		return
	}

	resp, rerr := h.svc.RegisterDCR(r.Context(), req, token)
	if rerr != nil {
		if rerr.Code == "SV_OAU201" {
			if tokenPresent && token == "" {
				w.Header().Set("WWW-Authenticate", "Bearer")
			} else {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			}
		}
		writeRFCError(w, rerr, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.WriteJSON(w, http.StatusCreated, resp)
}

// bearerToken extracts a Bearer token from the Authorization header.
// present reports whether a Bearer header was supplied; wellFormed is false
// for a non-Bearer Authorization header or an empty Bearer value.
func bearerToken(r *http.Request) (token string, present bool, wellFormed bool) {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if h == "" {
		return "", false, true
	}
	const prefix = "bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", true, false
	}
	tok := strings.TrimSpace(h[len(prefix):])
	if tok == "" {
		return "", true, false
	}
	return tok, true, true
}
