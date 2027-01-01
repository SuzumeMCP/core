package oauthentry

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
)

// tokenErrorStatus maps catalog HTTP statuses for the /token endpoint:
// SV_OAU301 (auth code not found) and SV_OAU302 (expired) are HTTP 400
// invalid_grant on /token even though the catalog base status is 404/410.
func tokenErrorStatus(e *errors.Error) int {
	switch e.Code {
	case "SV_OAU301", "SV_OAU302":
		return http.StatusBadRequest
	}
	return e.HTTPStatus
}

// writeTokenError writes an RFC error for /token and adds the DPoP headers
// (WWW-Authenticate: DPoP ... and a fresh DPoP-Nonce on SV_OAU208).
func (h *handler) writeTokenError(w http.ResponseWriter, r *http.Request, e *errors.Error) {
	switch e.Code {
	case "SV_OAU206":
		w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
	case "SV_OAU208":
		w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
		if nonce, err := h.svc.NewDPoPNonce(r.Context()); err == nil {
			w.Header().Set("DPoP-Nonce", nonce)
		}
	case "SV_OAU205":
		w.Header().Set("WWW-Authenticate", `Basic realm="suzumemcp"`)
	}
	writeRFCError(w, e, tokenErrorStatus(e))
}

// clientAuthFromRequest extracts client credentials from HTTP Basic
// (client_secret_basic, RFC 6749 §2.3.1: id and secret are form-urlencoded)
// or from the form body (client_secret_post / public client).
func clientAuthFromRequest(r *http.Request) oauth.ClientAuth {
	if h := r.Header.Get("Authorization"); len(h) >= 6 && strings.EqualFold(h[:6], "basic ") {
		user, pass, ok := r.BasicAuth()
		if ok {
			if u, err := url.QueryUnescape(user); err == nil {
				user = u
			}
			if p, err := url.QueryUnescape(pass); err == nil {
				pass = p
			}
			return oauth.ClientAuth{ClientID: user, ClientSecret: pass, Method: "basic"}
		}
		// Malformed Basic header: keep an empty client id so the domain
		// rejects with 401 invalid_client.
		return oauth.ClientAuth{Method: "basic"}
	}
	id := r.PostForm.Get("client_id")
	secret := r.PostForm.Get("client_secret")
	method := ""
	if secret != "" {
		method = "post"
	}
	return oauth.ClientAuth{ClientID: id, ClientSecret: secret, Method: method}
}

// handleToken serves POST /token (authorization_code and refresh_token).
func (h *handler) handleToken(w http.ResponseWriter, r *http.Request) {
	if !h.allowRate(w, r, h.limTok, "token") {
		return
	}
	if !isFormContentType(r) {
		writeRFCError(w, errors.New("SV_REQ103").WithDetail("Content-Type must be application/x-www-form-urlencoded"), http.StatusUnsupportedMediaType)
		return
	}
	if !parseFormLimited(w, r) {
		return
	}
	req := oauth.TokenRequest{
		GrantType:    r.PostForm.Get("grant_type"),
		Code:         r.PostForm.Get("code"),
		RedirectURI:  r.PostForm.Get("redirect_uri"),
		CodeVerifier: r.PostForm.Get("code_verifier"),
		RefreshToken: r.PostForm.Get("refresh_token"),
		Scope:        r.PostForm.Get("scope"),
		ClientAuth:   clientAuthFromRequest(r),
		DPoPProof:    r.Header.Get("DPoP"),
		HTTPMethod:   http.MethodPost,
		HTTPURL:      h.issuerBase(r) + PathToken,
	}
	resp, terr := h.svc.ExchangeToken(r.Context(), req)
	if terr != nil {
		h.writeTokenError(w, r, terr)
		return
	}
	hdr := w.Header()
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("Pragma", "no-cache")
	if resp.NextDPoPNonce != "" {
		hdr.Set("DPoP-Nonce", resp.NextDPoPNonce)
	}
	httpapi.WriteJSON(w, http.StatusOK, resp)
}

// handleRevoke serves POST /revoke (RFC 7009): revoking a refresh token
// revokes its whole family; revoking an access token revokes that token.
// Unknown tokens answer 200 with an empty body.
func (h *handler) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if !h.allowRate(w, r, h.limRev, "revoke") {
		return
	}
	if !isFormContentType(r) {
		writeRFCError(w, errors.New("SV_REQ103").WithDetail("Content-Type must be application/x-www-form-urlencoded"), http.StatusUnsupportedMediaType)
		return
	}
	if !parseFormLimited(w, r) {
		return
	}
	req := oauth.RevokeRequest{
		Token:         r.PostForm.Get("token"),
		TokenTypeHint: r.PostForm.Get("token_type_hint"),
		ClientAuth:    clientAuthFromRequest(r),
	}
	if rerr := h.svc.Revoke(r.Context(), req); rerr != nil {
		writeRFCError(w, rerr, 0)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}
