package oauth

import "github.com/SuzumeMCP/server/internal/errors"

// oauthErr builds a typed catalog error with a safe, fixed detail.
func oauthErr(code, detail string) *errors.Error {
	e := errors.New(code)
	if detail != "" {
		e = e.WithDetail(detail)
	}
	return e
}

// internalErr builds a 500 SV_SYS902 error with a fixed, non-secret detail.
func internalErr(detail string) *errors.Error {
	return errors.New("SV_SYS902").WithDetail(detail)
}

// rfcErrorNames maps every SV_OAU / SV_AUT / SV_REQ catalog code used by the
// OAuth endpoints to its RFC 6749 / 6750 / 9449 error value
// (docs/suzumemcp-errors-draft.md "OAuth エラー対応表").
var rfcErrorNames = map[string]string{
	"SV_OAU101": "invalid_grant",
	"SV_OAU102": "invalid_grant",
	"SV_OAU103": "invalid_client",
	"SV_OAU104": "invalid_request",
	"SV_OAU105": "unsupported_response_type",
	"SV_OAU106": "invalid_scope",
	"SV_OAU107": "unsupported_grant_type",
	"SV_OAU108": "invalid_redirect_uri",
	"SV_OAU109": "invalid_client_metadata",
	"SV_OAU201": "invalid_token",
	"SV_OAU202": "invalid_token",
	"SV_OAU203": "access_denied",
	"SV_OAU204": "access_denied",
	"SV_OAU205": "invalid_client",
	"SV_OAU206": "invalid_dpop_proof",
	"SV_OAU207": "invalid_token",
	"SV_OAU208": "use_dpop_nonce",
	"SV_OAU301": "invalid_grant",
	"SV_OAU302": "invalid_grant",
	"SV_REQ101": "invalid_request",
	"SV_REQ102": "invalid_request",
	"SV_REQ103": "invalid_request",
	"SV_REQ501": "invalid_request",
	"SV_AUT201": "insufficient_scope",
	"SV_AUT202": "invalid_token",
	"SV_AUT203": "invalid_token",
	"SV_AUT204": "invalid_token",
}

// RFCErrorName returns the RFC 6749 error field value for a catalog code, or
// "invalid_request" when the code has no dedicated mapping.
func RFCErrorName(code string) string {
	if v, ok := rfcErrorNames[code]; ok {
		return v
	}
	return "invalid_request"
}

// RFCErrorBody is the JSON error document of the OAuth endpoints: the
// standard RFC 6749 `error` field plus the catalog fields (`code` as the
// auxiliary SuzumeMCP code, name, layer, http_status, retryable, detail).
type RFCErrorBody struct {
	Error      string `json:"error"`
	Code       string `json:"code"`
	Name       string `json:"name"`
	Layer      string `json:"layer,omitempty"`
	HTTPStatus int    `json:"http_status"`
	Retryable  bool   `json:"retryable"`
	Detail     string `json:"detail,omitempty"`
}

// NewRFCErrorBody builds the RFC error document for e with an explicit HTTP
// status. status overrides e.HTTPStatus when the same catalog code is served
// with a different status on a specific endpoint (for example SV_OAU301 is
// 404 on lookup but 400 invalid_grant on /token).
func NewRFCErrorBody(e *errors.Error, status int) RFCErrorBody {
	if e == nil {
		e = errors.New("SV_SYS902")
	}
	if status == 0 {
		status = e.HTTPStatus
	}
	body := RFCErrorBody{
		Error:      RFCErrorName(e.Code),
		Code:       e.Code,
		Name:       e.Name,
		Layer:      e.Layer,
		HTTPStatus: status,
		Retryable:  e.Retryable,
		Detail:     e.Detail,
	}
	return body
}
