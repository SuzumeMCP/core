package httpapi

import (
	"bufio"
	"fmt"
	"log/slog"
	"net"
	"net/http"

	"github.com/SuzumeMCP/server/internal/errors"
)

// responseRecorder wraps an http.ResponseWriter to remember the status code and
// the number of body bytes written, so the access log and PanicRecover can act
// on what actually happened. It stays compatible with streaming handlers
// (SSE, long-poll) by implementing Flush and exposing the underlying writer via
// Unwrap (http.ResponseController).
type responseRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
	bytes       int64
}

func (rw *responseRecorder) WriteHeader(code int) {
	if rw.wroteHeader {
		return
	}
	rw.status = code
	rw.wroteHeader = true
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseRecorder) Write(b []byte) (int, error) {
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	n, err := rw.ResponseWriter.Write(b)
	rw.bytes += int64(n)
	return n, err
}

// Flush forwards to the underlying writer when it supports flushing.
func (rw *responseRecorder) Flush() {
	if f, ok := rw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack forwards to the underlying writer when it supports hijacking.
func (rw *responseRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := rw.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, fmt.Errorf("httpapi: underlying ResponseWriter does not support hijacking")
}

// Unwrap exposes the wrapped writer to http.ResponseController.
func (rw *responseRecorder) Unwrap() http.ResponseWriter { return rw.ResponseWriter }

// panicRecover is middleware 1 of §1.6: a panicking handler becomes
// 500 SV_SYS902 INTERNAL_ERROR with the catalog's JSON body. The panic value
// itself is never written to the response or the log (it could carry a secret):
// only its Go type and the request's non-secret fields are recorded.
func panicRecover(logger *slog.Logger) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := &responseRecorder{ResponseWriter: w}
			defer func() {
				v := recover()
				if v == nil {
					return
				}
				logger.Error("http: panic recovered",
					"request_id", RequestID(r.Context()),
					"method", r.Method,
					"path", r.URL.Path,
					"panic_type", fmt.Sprintf("%T", v),
				)
				if rec.wroteHeader {
					// The response is already on the wire; nothing more can be
					// changed safely.
					return
				}
				// Drop any partially prepared headers so the error response is
				// not sent with stale metadata. The request ID and the baseline
				// security headers are kept so the 500 can still be correlated and
				// is not cached.
				rid := w.Header().Get(HeaderRequestID)
				clearResponseHeaders(w.Header())
				setSecurityHeaders(w.Header(), SecurityPolicyFor(ProfileOfPath(r.URL.Path)))
				if rid != "" {
					w.Header().Set(HeaderRequestID, rid)
				}
				errors.WriteHTTP(w, errors.New("SV_SYS902"))
			}()
			next.ServeHTTP(rec, r)
		})
	}
}

// clearResponseHeaders removes every header set so far (used before writing a
// panic-recovery error).
func clearResponseHeaders(h http.Header) {
	for k := range h {
		delete(h, k)
	}
}
