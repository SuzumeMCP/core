package httpapi

import (
	"net/http"
	"strings"
	"sync"
)

// methodOrder is the order in which methods appear in an Allow header.
var methodOrder = []string{
	http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
	http.MethodPatch, http.MethodDelete, http.MethodOptions,
}

func joinAllow(allow []string) string { return strings.Join(allow, ", ") }

// methodTable holds every handler registered for one path pattern.
type methodTable struct {
	handlers map[string]http.Handler
}

func newMethodTable() *methodTable {
	return &methodTable{handlers: map[string]http.Handler{}}
}

// allow returns the methods this path accepts, including HEAD implicitly when
// GET is registered, in the canonical methodOrder.
func (t *methodTable) allow() []string {
	out := make([]string, 0, len(t.handlers)+1)
	for _, m := range methodOrder {
		if _, ok := t.handlers[m]; ok {
			out = append(out, m)
			continue
		}
		if m == http.MethodHead {
			if _, ok := t.handlers[http.MethodGet]; ok {
				out = append(out, http.MethodHead)
			}
		}
	}
	return out
}

// ServeHTTP dispatches to the handler registered for r.Method. HEAD falls back
// to the GET handler. A pattern may also register a "*" catch-all handler that
// receives every method not explicitly registered (used by /dav/ so that
// WebDAV verbs such as PROPPATCH/LOCK/MKCOL and any write method reach the
// entry and answer 405 SV_DAV301 with Allow instead of the generic 405
// SV_REQ302). A known path with no matching handler answers 405 SV_REQ302 with
// an Allow header.
func (t *methodTable) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := t.handlers[r.Method]
	if h == nil && r.Method == http.MethodHead {
		h = t.handlers[http.MethodGet]
	}
	if h == nil {
		h = t.handlers["*"]
	}
	if h == nil {
		WriteMethodNotAllowed(w, t.allow())
		return
	}
	h.ServeHTTP(w, r)
}

// Router assembles the single http.ServeMux of the server. Paths are matched
// with ServeMux semantics: literal segments win over {wildcard} segments
// (static path priority). Every registered path accepts only the methods it
// was registered with; any other path falls through to 404 SV_REQ301.
type Router struct {
	mux    *http.ServeMux
	routes map[string]*methodTable
	opts   Options

	chainMu sync.Mutex
	chain   http.Handler

	signerMu    sync.Mutex
	errorSigner ErrorResponseSigner
}

// NewRouter returns a Router with the catch-all 404 handler installed. Options
// default to a default configuration, a real clock, a discarding logger and an
// all-recommended lifecycle registry.
func NewRouter(opts Options) *Router {
	rt := &Router{
		mux:    http.NewServeMux(),
		routes: map[string]*methodTable{},
	}
	rt.opts = opts.withDefaults()
	rt.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		WriteNotFound(w)
	})
	return rt
}

// Handle registers h for method and pattern. pattern uses http.ServeMux syntax
// ("/profiles/{id}/profile.json"); it must not include a method prefix because
// the Router performs method matching itself so that 405 responses are JSON
// SV_REQ302 errors with an Allow header. GET also accepts HEAD. The special
// method "*" registers a catch-all handler for every other method of that
// pattern (it is not listed in Allow).
func (rt *Router) Handle(method, pattern string, h http.Handler) {
	if h == nil {
		panic("httpapi: nil handler for " + pattern)
	}
	if pattern == "" || pattern == "/" {
		panic("httpapi: cannot register " + pattern + " (reserved for the 404 handler)")
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		panic("httpapi: empty method for " + pattern)
	}
	t, ok := rt.routes[pattern]
	if !ok {
		t = newMethodTable()
		rt.routes[pattern] = t
		rt.mux.Handle(pattern, t)
	}
	if _, dup := t.handlers[m]; dup {
		panic("httpapi: duplicate route " + m + " " + pattern)
	}
	t.handlers[m] = h
	rt.chainMu.Lock()
	rt.chain = nil // invalidate the cached chain
	rt.chainMu.Unlock()
}

// HandleFunc is Handle with a function.
func (rt *Router) HandleFunc(method, pattern string, h http.HandlerFunc) {
	rt.Handle(method, pattern, h)
}

// SetErrorSigner registers the signer used for middleware-generated error
// responses on signed entries (the /node/v0 pre-signature 413). The chain
// reads the current signer on every request, so the call may happen before or
// after routes are registered.
func (rt *Router) SetErrorSigner(s ErrorResponseSigner) {
	rt.signerMu.Lock()
	rt.errorSigner = s
	rt.signerMu.Unlock()
}

func (rt *Router) currentErrorSigner() ErrorResponseSigner {
	rt.signerMu.Lock()
	defer rt.signerMu.Unlock()
	return rt.errorSigner
}

// Routes returns the registered route patterns (for diagnostics and tests).
func (rt *Router) Routes() []string {
	out := make([]string, 0, len(rt.routes))
	for p := range rt.routes {
		out = append(out, p)
	}
	return out
}

// Handler returns the complete handler: the middleware chain of
// implementation-plan §1.6 wrapped around the ServeMux. The chain is built
// once and cached until the next Handle call.
func (rt *Router) Handler() http.Handler {
	rt.chainMu.Lock()
	defer rt.chainMu.Unlock()
	if rt.chain == nil {
		rt.chain = rt.buildChain(rt.mux)
	}
	return rt.chain
}

// ServeHTTP implements http.Handler via Handler().
func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt.Handler().ServeHTTP(w, r)
}
