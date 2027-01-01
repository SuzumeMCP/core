package oauthentry

import (
	"encoding/json"
	stderrors "errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/ratelimit"
)

// Route paths of the OAuth endpoints (root-level, no /oauth prefix).
const (
	PathRegister        = "/register"
	PathAuthorize       = "/authorize"
	PathAuthorizeStatus = "/authorize/status"
	PathToken           = "/token"
	PathRevoke          = "/revoke"
)

// maxRequestBodyBytes bounds every OAuth request body.
const maxRequestBodyBytes = 64 * 1024

// RateLimits configures the per-client-IP sliding windows of the endpoints.
// Zero fields use the documented defaults.
type RateLimits struct {
	RegisterPerMinute  int
	TokenPerMinute     int
	AuthorizePerMinute int
	RevokePerMinute    int
}

// DefaultRateLimits returns the default per-IP limits of the OAuth endpoints.
func DefaultRateLimits() RateLimits {
	return RateLimits{
		RegisterPerMinute:  10,
		TokenPerMinute:     60,
		AuthorizePerMinute: 120,
		RevokePerMinute:    60,
	}
}

// Options configures Register. Service is required.
type Options struct {
	Config  *config.Config
	Clock   platform.Clock
	Logger  *slog.Logger
	Service *oauth.Service
	// RateLimits overrides the default per-IP endpoint limits.
	RateLimits RateLimits
}

type handler struct {
	cfg     *config.Config
	clock   platform.Clock
	logger  *slog.Logger
	svc     *oauth.Service
	trust   *platform.ProxyTrust
	limits  RateLimits
	limReg  *ratelimit.Limiter
	limTok  *ratelimit.Limiter
	limAuth *ratelimit.Limiter
	limRev  *ratelimit.Limiter
}

// Register adds the OAuth routes to r:
//
//	POST /register           dynamic client registration (RFC 7591, dcr_mode)
//	GET  /authorize          8-digit code waiting page
//	GET  /authorize/status   waiting-session status polling
//	POST /token              authorization_code / refresh_token grants
//	POST /revoke             token revocation (RFC 7009)
func Register(r *httpapi.Router, opts Options) error {
	if r == nil {
		return errors.NewInvalidConfig("oauthentry: nil router")
	}
	if opts.Service == nil {
		return errors.NewInvalidConfig("oauthentry: oauth service is required")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	limits := DefaultRateLimits()
	if opts.RateLimits.RegisterPerMinute > 0 {
		limits.RegisterPerMinute = opts.RateLimits.RegisterPerMinute
	}
	if opts.RateLimits.TokenPerMinute > 0 {
		limits.TokenPerMinute = opts.RateLimits.TokenPerMinute
	}
	if opts.RateLimits.AuthorizePerMinute > 0 {
		limits.AuthorizePerMinute = opts.RateLimits.AuthorizePerMinute
	}
	if opts.RateLimits.RevokePerMinute > 0 {
		limits.RevokePerMinute = opts.RateLimits.RevokePerMinute
	}
	nowFn := func() time.Time { return clock.Now() }
	h := &handler{
		cfg:     cfg,
		clock:   clock,
		logger:  opts.Logger,
		svc:     opts.Service,
		trust:   cfg.ProxyTrust(),
		limits:  limits,
		limReg:  ratelimit.New(limits.RegisterPerMinute, time.Minute, nowFn),
		limTok:  ratelimit.New(limits.TokenPerMinute, time.Minute, nowFn),
		limAuth: ratelimit.New(limits.AuthorizePerMinute, time.Minute, nowFn),
		limRev:  ratelimit.New(limits.RevokePerMinute, time.Minute, nowFn),
	}
	r.HandleFunc(http.MethodPost, PathRegister, h.handleRegister)
	r.HandleFunc(http.MethodGet, PathAuthorize, h.handleAuthorize)
	r.HandleFunc(http.MethodGet, PathAuthorizeStatus, h.handleAuthorizeStatus)
	r.HandleFunc(http.MethodPost, PathToken, h.handleToken)
	r.HandleFunc(http.MethodPost, PathRevoke, h.handleRevoke)
	return nil
}

// issuerBase returns the absolute public base URL used for RFC 9207 iss and
// for the DPoP htu comparison: the configured public_url, or (for an
// unconfigured development instance) https://<Host>.
func (h *handler) issuerBase(r *http.Request) string {
	if h.cfg.PublicURL != "" {
		return strings.TrimRight(h.cfg.PublicURL, "/")
	}
	if host := r.Host; validHostHeader(host) {
		return "https://" + host
	}
	return "https://localhost"
}

// validHostHeader accepts host[:port] (DNS name, IPv4 or bracketed IPv6).
func validHostHeader(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == ':', c == '[', c == ']':
		default:
			return false
		}
	}
	return true
}

// clientIP returns the client address string for rate-limit bucketing. The
// platform ProxyTrust only believes forwarding headers from trusted proxies.
func (h *handler) clientIP(r *http.Request) string {
	addr := h.trust.ClientIP(r)
	if !addr.IsValid() {
		return "unknown"
	}
	return addr.String()
}

// allowRate applies one per-IP sliding window. When the limit is reached it
// writes 429 SV_SYS501 with Retry-After and returns false.
func (h *handler) allowRate(w http.ResponseWriter, r *http.Request, lim *ratelimit.Limiter, bucket string) bool {
	ok, retry := lim.Allow(bucket + "|" + h.clientIP(r))
	if ok {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(ratelimit.RetryAfterSeconds(retry)))
	httpapi.WriteCode(w, "SV_SYS501")
	return false
}

// writeRFCError writes the OAuth error document: the RFC 6749 error field
// plus the SuzumeMCP catalog fields. status overrides the catalog status when
// needed (0 keeps e.HTTPStatus).
func writeRFCError(w http.ResponseWriter, e *errors.Error, status int) {
	if e == nil {
		e = errors.New("SV_SYS902")
	}
	if status == 0 {
		status = e.HTTPStatus
	}
	body := oauth.NewRFCErrorBody(e, status)
	w.Header().Set("Content-Type", httpapi.ContentTypeJSON)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(body)
}

// isMaxBytesError reports whether err came from http.MaxBytesReader.
func isMaxBytesError(err error) bool {
	var mbe *http.MaxBytesError
	return stderrors.As(err, &mbe)
}

// isFormContentType checks application/x-www-form-urlencoded (parameters allowed).
func isFormContentType(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return false
	}
	mt := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	return mt == "application/x-www-form-urlencoded"
}

// isJSONContentType checks application/json (charset parameter allowed).
func isJSONContentType(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return false
	}
	mt := strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	return mt == "application/json"
}

// parseFormLimited parses an urlencoded body with the size bound. It returns
// an error response code when the body is too large or malformed.
func parseFormLimited(w http.ResponseWriter, r *http.Request) (ok bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	if err := r.ParseForm(); err != nil {
		if isMaxBytesError(err) {
			writeRFCError(w, errors.New("SV_REQ501"), http.StatusRequestEntityTooLarge)
			return false
		}
		writeRFCError(w, errors.New("SV_REQ101"), http.StatusBadRequest)
		return false
	}
	return true
}
