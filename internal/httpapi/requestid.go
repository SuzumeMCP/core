package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
)

// HeaderRequestID is the response header carrying the server-generated request
// ID (also used by logs and, later, audit records).
const HeaderRequestID = "X-Request-ID"

type contextKey int

const (
	requestIDKey contextKey = iota + 1
	clientIPKey
	requestInfoKey
)

// requestInfo is shared between the middlewares of one request: RequestID
// creates it, TrustedProxyIP fills in the resolved client IP, and RequestID
// logs it when the handler has returned.
type requestInfo struct {
	clientIP netip.Addr
}

// RequestID returns the server-generated request ID stored in ctx, or "".
func RequestID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	s, _ := ctx.Value(requestIDKey).(string)
	return s
}

// ClientIP returns the client address resolved by the TrustedProxyIP
// middleware (platform.ProxyTrust: forwarding headers only from trusted
// proxies). The zero Addr is returned when no middleware ran.
func ClientIP(ctx context.Context) netip.Addr {
	if ctx == nil {
		return netip.Addr{}
	}
	addr, _ := ctx.Value(clientIPKey).(netip.Addr)
	return addr
}

var fallbackRequestCounter atomic.Uint64

// newRequestID returns a fresh unpredictable request ID. The value is an
// identifier, not a secret; crypto/rand (platform.NewNonce) is used so a
// client cannot predict log correlation values. If the entropy source fails a
// monotonic counter keeps IDs unique.
func newRequestID() string {
	if n, err := platform.NewNonce(16); err == nil {
		return "req_" + n
	}
	return "req_" + strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + strconv.FormatUint(fallbackRequestCounter.Add(1), 36)
}

// requestID is middleware 2 of §1.6: it assigns a server-generated request ID
// (an inbound X-Request-ID is never trusted or echoed), exposes it through the
// request context and the X-Request-ID response header, resolves the client IP
// from the shared requestInfo once the inner middlewares have run, and writes
// one access log record per request.
//
// The access log deliberately omits the query string (it can carry OAuth codes
// and tokens) and every header value; only method, path, status, duration,
// response size, request ID and the resolved client IP are recorded.
func requestID(logger *slog.Logger) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := newRequestID()
			info := &requestInfo{}
			ctx := context.WithValue(r.Context(), requestIDKey, id)
			ctx = context.WithValue(ctx, requestInfoKey, info)
			r = r.WithContext(ctx)
			w.Header().Set(HeaderRequestID, id)

			rec := &responseRecorder{ResponseWriter: w}
			start := time.Now()
			defer func() {
				status := rec.status
				if status == 0 {
					// A panic is unwinding; PanicRecover answers 500.
					status = http.StatusInternalServerError
				}
				attrs := []any{
					"request_id", id,
					"method", r.Method,
					"path", r.URL.Path,
					"status", status,
					"bytes", rec.bytes,
					"duration_ms", time.Since(start).Milliseconds(),
				}
				if info.clientIP.IsValid() {
					attrs = append(attrs, "client_ip", info.clientIP.String())
				}
				logger.Info("http: request", attrs...)
			}()
			next.ServeHTTP(rec, r)
		})
	}
}

// trustedProxyIP is middleware 7 of §1.6: the real client IP is resolved by
// platform.ProxyTrust, so X-Forwarded-For / CF-Connecting-IP are believed only
// when the immediate peer is one of the configured trusted_proxies CIDRs (and
// never when the list is empty).
func trustedProxyIP(trust *platform.ProxyTrust) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			addr := trust.ClientIP(r)
			if info, ok := r.Context().Value(requestInfoKey).(*requestInfo); ok && info != nil {
				info.clientIP = addr
			}
			ctx := context.WithValue(r.Context(), clientIPKey, addr)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
