package httpapi

import (
	"context"
	stderrors "errors"
	"net"
	"net/http"
	"os"
	"time"
)

// DefaultReceiveTimeout is the default receive (read) deadline applied to the
// streaming upload routes:
//
//	PUT  /api/v0/uploads/{id}/parts/{n}
//	PUT  /node/v0/jobs/{id}/content
//	POST /node/v0/jobs/{id}/live
//
// A slow or stalled upload that cannot deliver its body within the deadline
// answers 408 NP_TRN102 (REQUEST_TIMEOUT, retryable). Entries override it
// through their Options.ReceiveTimeout (tests inject a short value).
const DefaultReceiveTimeout = 60 * time.Second

// EffectiveReceiveTimeout returns configured, or DefaultReceiveTimeout when
// configured is non-positive.
func EffectiveReceiveTimeout(configured time.Duration) time.Duration {
	if configured <= 0 {
		return DefaultReceiveTimeout
	}
	return configured
}

// ArmReceiveDeadline starts the receive timeout of a streaming request: it
// sets a read deadline on the connection behind w through
// http.ResponseController (reaching past the middleware responseRecorder
// wrappers when the writer supports it) and derives a context deadline on the
// returned request for the same instant.
//
// The returned finish function must be called exactly once when the handler
// returns (typically deferred), with timedOut reporting whether the deadline
// fired:
//
//   - timedOut == false: cancels the bounded context and clears the read
//     deadline so the connection can be reused for the next keep-alive request.
//   - timedOut == true: cancels the bounded context but leaves the expired read
//     deadline in place. net/http then fails its post-handler drain of the
//     unread body immediately and closes the connection instead of blocking on
//     a stalled client.
func ArmReceiveDeadline(w http.ResponseWriter, r *http.Request, timeout time.Duration) (req *http.Request, finish func(timedOut bool)) {
	deadline := time.Now().Add(EffectiveReceiveTimeout(timeout))
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(deadline)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	r = r.WithContext(ctx)
	return r, func(timedOut bool) {
		cancel()
		if !timedOut {
			_ = rc.SetReadDeadline(time.Time{})
		}
	}
}

// IsReceiveTimeout reports whether err is a receive deadline failure: the
// connection read deadline (os.ErrDeadlineExceeded, or any net.Error whose
// Timeout reports true) or the request context deadline
// (context.DeadlineExceeded). Handlers map such read errors to 408 NP_TRN102.
func IsReceiveTimeout(err error) bool {
	if err == nil {
		return false
	}
	if stderrors.Is(err, os.ErrDeadlineExceeded) || stderrors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return stderrors.As(err, &ne) && ne.Timeout()
}
