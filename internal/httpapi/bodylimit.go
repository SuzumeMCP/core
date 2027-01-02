package httpapi

import (
	stderrors "errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/errors"
)

// NodePairBodyMaxBytes is the SNP v0.2.0 limit for pairing request bodies
// (NP_TRN103: "Applies to pre-signature pairing bodies (4 KiB)"). It is
// stricter than the general pre-signature limit and applied before any
// signature verification.
const NodePairBodyMaxBytes int64 = 4096

// BodyLimitForPath returns the pre-signature body limit for a request path:
//
//   - streaming == true: the route streams its body after authentication
//     (node chunks / live frames and /api/v0/uploads/{id}/parts/{part}); no
//     pre-read limit is applied here.
//   - limit is the maximum number of body bytes read before authentication.
//   - code is the catalog error returned when the body exceeds limit:
//     NP_TRN103 under /node/v0, SV_REQ501 everywhere else.
//
// Route-specific rules (implementation-plan §1.5 #3 and §1.6 item 3):
//   - /node/v0/pair and /node/v0/pair/...: min(defaultMax, 4 KiB), NP_TRN103.
//   - other /node/v0/* routes: defaultMax (pre_signature_body_max_bytes), NP_TRN103.
//   - /node/v0/jobs/{id}/content, /node/v0/jobs/{id}/live: streaming (no limit).
//   - /api/v0/uploads/{id}/parts/{part}: streaming (no limit).
//   - everything else: defaultMax, SV_REQ501.
//
// A non-positive defaultMax falls back to config.DefaultPreSignatureBodyMaxBytes.
func BodyLimitForPath(path string, defaultMax int64) (limit int64, code string, streaming bool) {
	if defaultMax <= 0 {
		defaultMax = config.DefaultPreSignatureBodyMaxBytes
	}
	if IsStreamingBodyRoute(path) {
		return 0, "", true
	}
	if path == "/node/v0/pair" || strings.HasPrefix(path, "/node/v0/pair/") {
		if defaultMax < NodePairBodyMaxBytes {
			return defaultMax, "NP_TRN103", false
		}
		return NodePairBodyMaxBytes, "NP_TRN103", false
	}
	if strings.HasPrefix(path, "/node/v0/") {
		return defaultMax, "NP_TRN103", false
	}
	return defaultMax, "SV_REQ501", false
}

// IsStreamingBodyRoute reports whether path is a streaming upload route whose
// body is read incrementally only after authentication (never buffered before
// signature verification). Board Profile routes enforce their own per-route
// limits after authentication and answer 413 BO_REQ501, so the generic
// pre-signature limit does not apply to them.
func IsStreamingBodyRoute(path string) bool {
	if strings.HasPrefix(path, "/node/v0/jobs/") {
		if strings.HasSuffix(path, "/content") || strings.HasSuffix(path, "/live") {
			return true
		}
	}
	if strings.HasPrefix(path, "/api/v0/uploads/") && strings.Contains(path, "/parts/") {
		return true
	}
	if strings.HasPrefix(path, "/board/v0/") {
		return true
	}
	return false
}

// IsBodyTooLarge reports whether err is the *http.MaxBytesError returned by a
// body wrapped by the pre-signature limit (or by http.MaxBytesReader inside a
// handler). Handlers map it to SV_REQ501 or NP_TRN103 (see BodyLimitForPath).
func IsBodyTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return stderrors.As(err, &mbe)
}

// ErrorResponseSigner lets a signed entry (entry/nodev0) sign an error
// response produced by the middleware before any handler ran (for example
// the 413 NP_TRN103 pre-signature body limit). It receives the request, the
// response header map to populate, the HTTP status and the exact JSON error
// body. Returning true means signature headers were set and the middleware
// writes the response itself.
type ErrorResponseSigner func(r *http.Request, h http.Header, status int, body []byte) bool

// preSignatureBodyLimit is middleware 3 of §1.6: the route-specific body limit
// is enforced before any authentication or signature verification. A declared
// Content-Length above the limit is rejected immediately without reading a
// single byte; otherwise the body is wrapped in http.MaxBytesReader so a
// chunked or understated body cannot exceed the limit either.
//
// When signer is non-nil (the /node/v0 entry registers one) the 413 error
// response is signed before it is written so every /node/v0 response carries
// a server_key signature.
func preSignatureBodyLimit(defaultMax int64, signer func() ErrorResponseSigner) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			limit, code, streaming := BodyLimitForPath(r.URL.Path, defaultMax)
			if streaming {
				next.ServeHTTP(w, r)
				return
			}
			if r.ContentLength > limit {
				setSecurityHeaders(w.Header(), SecurityPolicyForPath(r.URL.Path))
				e := errors.New(code).WithDetail(fmt.Sprintf("request body limit is %d bytes", limit))
				status := e.HTTPStatus
				if status < 100 || status > 599 {
					status = http.StatusInternalServerError
				}
				// The /node/v0 boundary answers the SNP v0.2.0 §11 error envelope
				// with the bare SNP code; every other path keeps the flat Server
				// error object.
				if strings.HasPrefix(r.URL.Path, "/node/v0/") {
					if body, err := errors.MarshalSNPEnvelope(e); err == nil {
						h := w.Header()
						h.Set("Cache-Control", "no-transform")
						if signer != nil {
							if s := signer(); s != nil {
								s(r, h, status, body)
							}
						}
						h.Set("Content-Type", "application/json; charset=utf-8")
						w.WriteHeader(status)
						_, _ = w.Write(body)
						return
					}
				}
				errors.WriteHTTP(w, e)
				return
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}
