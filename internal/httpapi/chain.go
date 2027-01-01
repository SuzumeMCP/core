package httpapi

import "net/http"

// middleware is the standard net/http middleware shape.
type middleware func(next http.Handler) http.Handler

// apply chains middlewares so that the first argument is the outermost.
func apply(next http.Handler, mws ...middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		next = mws[i](next)
	}
	return next
}

// buildChain wires the middleware chain of implementation-plan §1.6 around the
// final handler. The first middleware listed is the outermost one:
//
//	PanicRecover -> RequestID -> PreSignatureBodyLimit -> DeprecationSunset
//	-> SecurityHeaders -> boardSchemaHeader -> ProfileGate -> TrustedProxyIP -> next
func (rt *Router) buildChain(next http.Handler) http.Handler {
	return apply(next,
		panicRecover(rt.opts.Logger),
		requestID(rt.opts.Logger),
		preSignatureBodyLimit(rt.opts.Config.PreSignatureBodyMaxBytes, rt.currentErrorSigner),
		deprecationSunset(rt.opts.Lifecycle, rt.opts.Clock),
		securityHeaders(),
		boardSchemaHeader(rt.opts.BoardSchemaVersion),
		profileGate(rt.opts.Gate),
		trustedProxyIP(rt.opts.Config.ProxyTrust()),
	)
}
