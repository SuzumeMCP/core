// Package dav is the L4 entry package for read-only WebDAV at /dav/*:
// OPTIONS, PROPFIND, GET and HEAD over the virtual tree, with Basic
// authentication limited to scope-limited DAV app passwords and 403 SV_DAV201
// minimal disclosure on paths outside the principal's permission filter
// (PR-15).
//
// Allowed internal imports: L0, core, httpapi, internal/files, internal/authz.
package dav

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/platform"
)

const (
	// PathDAV is the exact /dav (no trailing slash) pattern.
	PathDAV = "/dav"
	// PathDAVSubtree matches /dav/ and every path below it.
	PathDAVSubtree = "/dav/{rest...}"
	// MaxPropfindBodyBytes is the PROPFIND request body limit (64 KiB).
	MaxPropfindBodyBytes int64 = 64 * 1024
	// davAllowMethods is the Allow header of the read-only surface.
	davAllowMethods = "OPTIONS, PROPFIND, GET, HEAD"
	// davBasicChallenge is the WWW-Authenticate challenge of /dav/.
	davBasicChallenge = `Basic realm="SuzumeMCP WebDAV", charset="UTF-8"`
)

// Options configures Register.
type Options struct {
	Config *config.Config
	Clock  platform.Clock
	Logger *slog.Logger
	// Core is the shared use-case gateway (files tree, authz engine, DAV auth,
	// audit).
	Core *core.App
}

type handler struct {
	cfg  *config.Config
	core *core.App
}

// Register installs the /dav and /dav/{rest...} catch-all handlers. Every HTTP
// method reaches the handler (the Router "*" fallback) so WebDAV verbs and
// write methods answer 405 SV_DAV301 with Allow instead of the generic 405
// SV_REQ302.
func Register(r *httpapi.Router, opts Options) error {
	if r == nil {
		return errors.NewInvalidConfig("daventry: nil router")
	}
	if opts.Core == nil {
		return errors.NewInvalidConfig("daventry: core app is required")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	h := &handler{cfg: cfg, core: opts.Core}
	r.Handle("*", PathDAV, h)
	r.Handle("*", PathDAVSubtree, h)
	return nil
}

func setDAVHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox")
}

// ServeHTTP is the single entry for all /dav requests.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setDAVHeaders(w.Header())
	if !davHTTPS(r, h.cfg) {
		errors.WriteHTTP(w, errors.New("SV_AUT201").WithDetail("HTTPS is required for /dav/"))
		return
	}
	if h.cfg != nil && !h.cfg.Files.WebDAVEnabled {
		errors.WriteHTTP(w, errors.New("SV_AUT204").WithDetail("WebDAV is disabled (files.webdav_enabled=false)"))
		return
	}
	if h.core.Files() == nil || h.core.Authz() == nil {
		errors.WriteHTTP(w, errors.New("SV_SYS902").WithDetail("dav service is not wired"))
		return
	}
	// Every request must authenticate first, including write methods, so an
	// unauthenticated caller learns nothing about the surface.
	ident, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodOptions:
		h.handleOptions(w, r)
	case "PROPFIND":
		h.handlePropfind(w, r, ident)
	case http.MethodGet, http.MethodHead:
		h.handleGet(w, r, ident)
	default:
		// Write methods and PROPPATCH/LOCK/UNLOCK/MKCOL/COPY/MOVE: 405 SV_DAV301
		// with Allow.
		w.Header().Set("Allow", davAllowMethods)
		errors.WriteHTTP(w, errors.New("SV_DAV301").WithDetail("write-type requests and PROPPATCH/LOCK/UNLOCK are not allowed on the read-only WebDAV surface"))
	}
}

func davHTTPS(r *http.Request, cfg *config.Config) bool {
	if r.TLS != nil {
		return true
	}
	// A TLS-terminating reverse proxy signals HTTPS via X-Forwarded-Proto, and
	// only when the immediate peer is a trusted proxy.
	peer, ok := platform.ParseIP(r.RemoteAddr)
	if !ok {
		return false
	}
	var trust *platform.ProxyTrust
	if cfg != nil {
		trust = cfg.ProxyTrust()
	}
	if trust == nil || !trust.IsTrusted(peer) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func clientIPFor(r *http.Request, cfg *config.Config) string {
	var trust *platform.ProxyTrust
	if cfg != nil {
		trust = cfg.ProxyTrust()
	}
	if trust != nil {
		if addr := trust.ClientIP(r); addr.IsValid() {
			return addr.String()
		}
	}
	return r.RemoteAddr
}

func davChallenge(w http.ResponseWriter, detail string) {
	w.Header().Set("WWW-Authenticate", davBasicChallenge)
	errors.WriteHTTP(w, errors.New("SV_OAU201").WithDetail(detail))
}

// authenticate verifies Basic credentials carrying a DAV app password.
// OAuth Bearer tokens and Console session cookies are never accepted.
func (h *handler) authenticate(w http.ResponseWriter, r *http.Request) (core.DAVIdentity, bool) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if header == "" {
		davChallenge(w, "Basic authentication with a DAV app password is required for /dav/")
		return core.DAVIdentity{}, false
	}
	scheme, credentials, ok := strings.Cut(header, " ")
	if !ok || strings.TrimSpace(credentials) == "" {
		davChallenge(w, "malformed Authorization header")
		return core.DAVIdentity{}, false
	}
	if strings.EqualFold(scheme, "Bearer") {
		// OAuth access tokens / static bearer tokens are not a /dav/
		// credential: refuse with 403 SV_AUT202 (audience mismatch).
		errors.WriteHTTP(w, errors.New("SV_AUT202").WithDetail("Bearer tokens are not accepted on /dav/; use a DAV app password with Basic authentication"))
		return core.DAVIdentity{}, false
	}
	if !strings.EqualFold(scheme, "Basic") {
		davChallenge(w, "only Basic authentication with a DAV app password is accepted on /dav/")
		return core.DAVIdentity{}, false
	}
	raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(credentials))
	if derr != nil || !bytes.ContainsRune(raw, ':') {
		davChallenge(w, "malformed Basic credentials")
		return core.DAVIdentity{}, false
	}
	username, credential, _ := strings.Cut(string(raw), ":")
	if username == "" || credential == "" {
		davChallenge(w, "invalid WebDAV credentials")
		return core.DAVIdentity{}, false
	}
	out := h.core.AuthenticateDAV(r.Context(), username, credential, clientIPFor(r, h.cfg))
	if out.Err != nil {
		switch out.Err.Code {
		case "SV_SYS501":
			if out.RetryAfter > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(out.RetryAfter))
			}
			errors.WriteHTTP(w, out.Err)
		case "SV_OAU201":
			w.Header().Set("WWW-Authenticate", davBasicChallenge)
			errors.WriteHTTP(w, out.Err)
		default:
			errors.WriteHTTP(w, out.Err)
		}
		return core.DAVIdentity{}, false
	}
	return out.Identity, true
}

func (h *handler) handleOptions(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("DAV", "1")
	w.Header().Set("Allow", davAllowMethods)
	w.Header().Set("MS-Author-Via", "DAV")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
}

// davVirtualPath maps the request URL path (/dav/...) onto the unified virtual
// tree path ("/", "/server/...", "/nodes/..."). Path traversal and malformed
// segments fail closed.
func davVirtualPath(r *http.Request) (string, *errors.Error) {
	p := r.URL.Path
	var rest string
	switch {
	case p == "/dav" || p == "/dav/":
		return "/", nil
	case strings.HasPrefix(p, "/dav/"):
		rest = strings.TrimPrefix(p, "/dav")
	default:
		return "", errors.New("SV_REQ301")
	}
	if strings.ContainsRune(rest, '\\') {
		return "", errors.New("SV_FIL101").WithDetail("path contains a backslash")
	}
	norm, e := authz.NormalizePath(rest, authz.PathModePOSIX, true, "")
	if e != nil {
		return "", e
	}
	return norm, nil
}

func splitNodeVpath(vpath string) (nodeID, rest string) {
	if !strings.HasPrefix(vpath, "/nodes/") {
		return "", ""
	}
	r := strings.TrimPrefix(vpath, "/nodes/")
	if i := strings.IndexByte(r, '/'); i >= 0 {
		return r[:i], r[i:]
	}
	return r, ""
}

func (h *handler) allowed(ctx context.Context, principalID, resource, nodeID, vpath string) bool {
	dec := h.core.Authz().Evaluate(ctx, authz.Request{
		Surface:     authz.SurfaceServer,
		PrincipalID: principalID,
		NodeID:      nodeID,
		Operation:   "std.fs.read",
		Resource:    resource,
		Path:        vpath,
		PathMode:    authz.PathModePOSIX,
	})
	return dec.Allowed
}

// allowedPath reports whether vpath is inside the principal's permission
// filter. "/" and "/nodes" are fixed virtual containers; every other path is
// decided by the single authz engine (grants + deny_paths + stops).
func (h *handler) allowedPath(ctx context.Context, ident core.DAVIdentity, vpath string) bool {
	switch {
	case vpath == "/" || vpath == "/nodes":
		return true
	case vpath == "/server" || strings.HasPrefix(vpath, "/server/"):
		return h.allowed(ctx, ident.PrincipalID, "server_file.read", "", vpath)
	case strings.HasPrefix(vpath, "/nodes/"):
		nodeID, _ := splitNodeVpath(vpath)
		return h.allowed(ctx, ident.PrincipalID, "node_file.read", nodeID, vpath)
	default:
		return false
	}
}

var errDAVAccessDenied = errors.New("SV_DAV201").WithDetail("access to this WebDAV path is denied")

// resolve returns the entry of vpath after the authorization filter. A path
// outside the filter answers 403 SV_DAV201 whose detail never carries the real
// path, the deny_paths rule or the internal node_id.
func (h *handler) resolve(ctx context.Context, ident core.DAVIdentity, vpath string) (files.DAVEntry, bool, *errors.Error) {
	switch {
	case vpath == "/" || vpath == "/nodes":
		return h.core.Files().DAVStat(ctx, vpath)
	case vpath == "/server" || strings.HasPrefix(vpath, "/server/"), strings.HasPrefix(vpath, "/nodes/"):
		if !h.allowedPath(ctx, ident, vpath) {
			return files.DAVEntry{}, false, errDAVAccessDenied
		}
		return h.core.Files().DAVStat(ctx, vpath)
	default:
		return files.DAVEntry{}, false, nil
	}
}

// writeResolveError renders the result of resolve/list failures.
func (h *handler) writeResolveError(w http.ResponseWriter, r *http.Request, ident core.DAVIdentity, e *errors.Error) {
	if e == nil {
		errors.WriteHTTP(w, errors.New("SV_SYS902"))
		return
	}
	if e.Code == "SV_DAV201" {
		h.core.RecordDAVAccessDenied(r.Context(), ident.PrincipalID)
	}
	errors.WriteHTTP(w, e)
}

// listAuthorized lists the direct children of a directory, dropping every
// entry outside the principal's permission filter (no-grant nodes, deny_paths
// matches, noise files). Denied children never appear in a parent PROPFIND.
func (h *handler) listAuthorized(ctx context.Context, ident core.DAVIdentity, dir files.DAVEntry) ([]files.DAVEntry, *errors.Error) {
	raw, exists, e := h.core.Files().DAVList(ctx, dir.Path)
	if e != nil {
		return nil, e
	}
	if !exists {
		return nil, nil
	}
	out := make([]files.DAVEntry, 0, len(raw))
	for _, c := range raw {
		if !h.allowedPath(ctx, ident, c.Path) {
			continue
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// ---------------------------------------------------------------- PROPFIND

type propfindRequest struct {
	allProp  bool
	propName bool
	props    []string // local names in the DAV: namespace
}

// parsePropfindBody parses a PROPFIND XML body with strict settings: no DTD /
// DOCTYPE directives and no custom entities (Entity is an empty map, so only
// the five predefined entities resolve), UTF-8 only, root {DAV:}propfind.
// External entities are never resolved. An empty body means allprop.
func parsePropfindBody(body []byte) (propfindRequest, *errors.Error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return propfindRequest{allProp: true}, nil
	}
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = true
	dec.Entity = map[string]string{}
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		if charset == "" || strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "utf8") {
			return input, nil
		}
		return nil, fmt.Errorf("unsupported charset %q", charset)
	}
	var out propfindRequest
	rootSeen := false
	depth := 0
	inProp := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return propfindRequest{}, errors.New("SV_REQ101").WithDetail("PROPFIND body is not well-formed XML")
		}
		switch t := tok.(type) {
		case xml.Directive:
			return propfindRequest{}, errors.New("SV_REQ101").WithDetail("DOCTYPE / DTD directives are not allowed in PROPFIND bodies")
		case xml.StartElement:
			if !rootSeen {
				rootSeen = true
				if t.Name.Space != "DAV:" || t.Name.Local != "propfind" {
					return propfindRequest{}, errors.New("SV_REQ101").WithDetail("PROPFIND body root must be {DAV:}propfind")
				}
				depth = 1
				continue
			}
			depth++
			if depth == 2 && t.Name.Space == "DAV:" {
				switch t.Name.Local {
				case "allprop":
					out.allProp = true
				case "propname":
					out.propName = true
				case "prop":
					inProp = true
				}
			} else if inProp && depth == 3 && t.Name.Space == "DAV:" {
				out.props = append(out.props, t.Name.Local)
			}
		case xml.EndElement:
			if depth == 2 && inProp {
				inProp = false
			}
			depth--
		}
	}
	if !rootSeen {
		return propfindRequest{}, errors.New("SV_REQ101").WithDetail("PROPFIND body is empty")
	}
	if !out.allProp && !out.propName && len(out.props) == 0 {
		out.allProp = true
	}
	return out, nil
}

func (h *handler) handlePropfind(w http.ResponseWriter, r *http.Request, ident core.DAVIdentity) {
	depthHdr := strings.ToLower(strings.TrimSpace(r.Header.Get("Depth")))
	// RFC 4918: an absent Depth means infinity; this server refuses infinity.
	if depthHdr == "" || depthHdr == "infinity" {
		errors.WriteHTTP(w, errors.New("SV_AUT201").WithDetail("PROPFIND Depth: infinity is not supported on /dav/"))
		return
	}
	if depthHdr != "0" && depthHdr != "1" {
		errors.WriteHTTP(w, errors.New("SV_REQ102").WithDetail("Depth must be 0 or 1"))
		return
	}
	body, rerr := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPropfindBodyBytes))
	if rerr != nil {
		if httpapi.IsBodyTooLarge(rerr) {
			errors.WriteHTTP(w, errors.New("SV_REQ501").WithDetail("PROPFIND body exceeds 64 KiB"))
			return
		}
		errors.WriteHTTP(w, errors.New("SV_REQ101").WithDetail("PROPFIND body could not be read"))
		return
	}
	req, perr := parsePropfindBody(body)
	if perr != nil {
		errors.WriteHTTP(w, perr)
		return
	}
	vpath, ve := davVirtualPath(r)
	if ve != nil {
		errors.WriteHTTP(w, ve)
		return
	}
	ctx := r.Context()
	entry, exists, e := h.resolve(ctx, ident, vpath)
	if e != nil {
		h.writeResolveError(w, r, ident, e)
		return
	}
	if !exists {
		errors.WriteHTTP(w, errors.New("SV_FIL301").WithDetail("resource does not exist"))
		return
	}
	items := []davItem{{entry: entry, href: davHref(entry.Path, entry.IsDir)}}
	if depthHdr == "1" && entry.IsDir {
		children, le := h.listAuthorized(ctx, ident, entry)
		if le != nil {
			h.writeResolveError(w, r, ident, le)
			return
		}
		for _, c := range children {
			items = append(items, davItem{entry: c, href: davHref(c.Path, c.IsDir)})
		}
	}
	writeMultistatus(w, items, req)
}

// davHref builds the percent-encoded DAV href of a virtual path; collections
// carry a trailing slash.
func davHref(vpath string, isDir bool) string {
	p := "/dav"
	if vpath != "/" {
		p += vpath
	}
	if isDir && !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return (&url.URL{Path: p}).EscapedPath()
}

type davItem struct {
	entry files.DAVEntry
	href  string
}

// xmlEscape escapes text for use in XML element content. html.EscapeString
// produces numeric character references for quotes (&#34; / &#39;), which are
// valid XML character references, and is recognized as an escaping routine.
func xmlEscape(s string) string {
	return html.EscapeString(s)
}

// davPropValue returns (innerXML, supported) for one property of an entry.
func davPropValue(e files.DAVEntry, name string) (string, bool) {
	switch name {
	case "resourcetype":
		if e.IsDir {
			return "<D:collection/>", true
		}
		return "", true
	case "displayname":
		dn := e.Name
		if e.Path == "/" {
			dn = ""
		}
		return xmlEscape(dn), true
	case "getcontentlength":
		if e.IsDir {
			return "", false
		}
		return strconv.FormatInt(e.Size, 10), true
	case "getcontenttype":
		if e.IsDir || e.MimeType == "" {
			return "", false
		}
		return xmlEscape(e.MimeType), true
	case "getetag":
		if e.IsDir || e.ETag == "" {
			return "", false
		}
		return xmlEscape(e.ETag), true
	case "getlastmodified":
		if e.ModTime <= 0 {
			return "", false
		}
		return time.Unix(e.ModTime, 0).UTC().Format(http.TimeFormat), true
	case "supportedlock":
		return "", true
	default:
		return "", false
	}
}

var allDAVProps = []string{"resourcetype", "displayname", "getcontentlength", "getcontenttype", "getetag", "getlastmodified", "supportedlock"}

func writeMultistatus(w http.ResponseWriter, items []davItem, req propfindRequest) {
	var b bytes.Buffer
	b.WriteString(xml.Header)
	b.WriteString(`<D:multistatus xmlns:D="DAV:">`)
	for _, it := range items {
		b.WriteString("<D:response><D:href>")
		b.WriteString(xmlEscape(it.href))
		b.WriteString("</D:href>")
		if req.propName {
			b.WriteString(`<D:propstat><D:prop>`)
			for _, name := range allDAVProps {
				if _, ok := davPropValue(it.entry, name); ok {
					b.WriteString("<D:" + name + "/>")
				}
			}
			b.WriteString(`</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>`)
		} else if req.allProp {
			b.WriteString(`<D:propstat><D:prop>`)
			for _, name := range allDAVProps {
				if val, ok := davPropValue(it.entry, name); ok {
					if val == "" {
						b.WriteString("<D:" + name + "/>")
					} else {
						b.WriteString("<D:" + name + ">" + val + "</D:" + name + ">")
					}
				}
			}
			b.WriteString(`</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>`)
		} else {
			var found, missing bytes.Buffer
			for _, name := range req.props {
				if val, ok := davPropValue(it.entry, name); ok {
					if val == "" {
						found.WriteString("<D:" + name + "/>")
					} else {
						found.WriteString("<D:" + name + ">" + val + "</D:" + name + ">")
					}
				} else {
					missing.WriteString("<D:" + xmlEscape(name) + "/>")
				}
			}
			if found.Len() > 0 {
				b.WriteString(`<D:propstat><D:prop>` + found.String() + `</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>`)
			}
			if missing.Len() > 0 {
				b.WriteString(`<D:propstat><D:prop>` + missing.String() + `</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>`)
			}
		}
		b.WriteString("</D:response>")
	}
	b.WriteString("</D:multistatus>")
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusMultiStatus)
	_, _ = w.Write(b.Bytes())
}

// ---------------------------------------------------------------- GET/HEAD

func (h *handler) handleGet(w http.ResponseWriter, r *http.Request, ident core.DAVIdentity) {
	vpath, ve := davVirtualPath(r)
	if ve != nil {
		errors.WriteHTTP(w, ve)
		return
	}
	ctx := r.Context()
	entry, exists, e := h.resolve(ctx, ident, vpath)
	if e != nil {
		h.writeResolveError(w, r, ident, e)
		return
	}
	if !exists {
		errors.WriteHTTP(w, errors.New("SV_FIL301").WithDetail("resource does not exist"))
		return
	}
	if entry.IsDir {
		children, le := h.listAuthorized(ctx, ident, entry)
		if le != nil {
			h.writeResolveError(w, r, ident, le)
			return
		}
		var b strings.Builder
		for _, c := range children {
			b.WriteString(c.Name)
			if c.IsDir {
				b.WriteString("/")
			}
			b.WriteString("\n")
		}
		name := entry.Name
		if name == "" {
			name = "dav"
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", contentDisposition("attachment", name+".txt"))
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", strconv.Itoa(b.Len()))
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, b.String())
		return
	}
	inline := davInlineAllowed(entry.Name, entry.MimeType)
	disp := "attachment"
	if inline {
		disp = "inline"
	}
	ct := strings.TrimSpace(entry.MimeType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	rc, oe := h.core.Files().DAVOpen(ctx, entry)
	if oe != nil {
		h.writeResolveError(w, r, ident, oe)
		return
	}
	defer func() { _ = rc.Close() }()
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", contentDisposition(disp, entry.Name))
	if entry.ETag != "" {
		w.Header().Set("ETag", entry.ETag)
	}
	var mod time.Time
	if entry.ModTime > 0 {
		mod = time.Unix(entry.ModTime, 0).UTC()
	}
	// HTML/SVG/etc are forced to attachment (handled by davInlineAllowed);
	// nosniff + CSP sandbox are on every response.
	if rs, ok := rc.(io.ReadSeeker); ok {
		http.ServeContent(w, r, "", mod, rs)
		return
	}
	if r.Method == http.MethodHead {
		if entry.Size >= 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(entry.Size, 10))
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

// davInlineAllowed mirrors the share classification: only images (never SVG),
// video, audio and text/plain may be served inline; HTML/XHTML/SVG/XML/JS/CSS
// and every other binary type are forced to attachment.
func davInlineAllowed(name, mimeType string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".html", ".htm", ".xhtml", ".xht", ".svg", ".svgz", ".xml", ".xsl", ".xslt", ".js", ".mjs", ".cjs", ".css", ".jar", ".swf":
		return false
	}
	base := strings.ToLower(strings.TrimSpace(mimeType))
	if i := strings.IndexByte(base, ';'); i >= 0 {
		base = strings.TrimSpace(base[:i])
	}
	switch {
	case strings.HasPrefix(base, "image/"):
		return base != "image/svg+xml"
	case strings.HasPrefix(base, "video/"), strings.HasPrefix(base, "audio/"):
		return true
	case base == "text/plain":
		return true
	default:
		return false
	}
}

func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "_")
	if i := strings.LastIndexAny(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" || out == "." || out == ".." {
		return "download"
	}
	return out
}

func asciiFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r >= 0x20 && r < 0x7f && r != '"' && r != '\\' && r != ';' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "download"
	}
	return b.String()
}

func contentDisposition(disposition, name string) string {
	clean := sanitizeFilename(name)
	esc := strings.ReplaceAll(url.PathEscape(clean), "+", "%2B")
	return disposition + `; filename="` + asciiFilename(clean) + `"; filename*=UTF-8''` + esc
}
