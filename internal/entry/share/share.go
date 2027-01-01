// Package share is the L4 entry package for GET/HEAD /f/{token}: the public
// share-link download surface with unified 404 responses and two-layer
// counting (PR-15).
//
// Allowed internal imports: L0, core, httpapi, internal/files.
package share

import (
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/core"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/platform"
)

// PathShare is the public share-link route.
const PathShare = "/f/{token}"

// maxShareTokenLen bounds the token taken from the path (the issued tokens
// are 43 chars; anything far longer cannot match a stored hash).
const maxShareTokenLen = 512

// Options configures Register.
type Options struct {
	Config *config.Config
	Clock  platform.Clock
	Logger *slog.Logger
	// Core is the shared use-case gateway (share delivery + audit).
	Core *core.App
}

type handler struct {
	cfg  *config.Config
	core *core.App
}

// Register adds GET/HEAD /f/{token} to r. HEAD falls back to the GET handler
// (httpapi method table); any other method answers 405 with Allow: GET, HEAD
// and still carries the mandatory share headers through the httpapi chain.
func Register(r *httpapi.Router, opts Options) error {
	if r == nil {
		return errors.NewInvalidConfig("shareentry: nil router")
	}
	if opts.Core == nil {
		return errors.NewInvalidConfig("shareentry: core app is required")
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.Default()
	}
	h := &handler{cfg: cfg, core: opts.Core}
	r.HandleFunc(http.MethodGet, PathShare, h.handle)
	return nil
}

// setShareHeaders writes the six mandatory share headers on every /f/
// response (success, 403/404/405, 304, 416).
func setShareHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func (h *handler) handle(w http.ResponseWriter, r *http.Request) {
	setShareHeaders(w.Header())
	ctx := r.Context()
	if h.core.Files() == nil {
		errors.WriteHTTP(w, errors.New("SV_SYS902").WithDetail("files service is not wired"))
		return
	}
	// /f/ OFF -> 403 SV_AUT204 (layer disabled). The feature check precedes any
	// token lookup so a disabled feature never reveals whether a token exists.
	if !h.core.ShareEnabled(ctx) {
		errors.WriteHTTP(w, errors.New("SV_AUT204").WithDetail("URL sharing is disabled (files.share_enabled=false)"))
		return
	}
	token := r.PathValue("token")
	if token == "" || len(token) > maxShareTokenLen {
		h.unifiedNotFound(w, r, "SV_SHR301", "")
		return
	}
	res, e := h.core.ValidateShare(ctx, token)
	if e != nil {
		if !isShareRefusal(e.Code) {
			errors.WriteHTTP(w, e)
			return
		}
		h.unifiedNotFound(w, r, e.Code, "")
		return
	}

	etag := `"` + res.BlobSHA256 + `"`
	method := r.Method
	if method != http.MethodHead {
		method = http.MethodGet
	}
	inline := shareInlineAllowed(res.FileName, res.MimeType) && r.URL.Query().Get("dl") != "1"
	disposition := "attachment"
	if inline {
		disposition = "inline"
	}
	cd := contentDisposition(disposition, res.FileName)
	ct := strings.TrimSpace(res.MimeType)
	if ct == "" {
		ct = "application/octet-stream"
	}

	// Conditional GET/HEAD: a matching If-None-Match (or If-Modified-Since)
	// answers 304 and is never counted.
	if notModified(r, etag, res.ModTime) {
		w.Header().Set("ETag", etag)
		w.WriteHeader(http.StatusNotModified)
		return
	}

	status := http.StatusOK
	start, length := int64(0), res.FileSize
	contentRange := ""
	if method == http.MethodGet {
		if br := parseByteRange(r.Header.Get("Range"), res.FileSize); br.unsatisfiable {
			// 416 is never counted.
			w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(res.FileSize, 10))
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		} else if br.ok {
			status = http.StatusPartialContent
			start, length = br.start, br.length
			contentRange = "bytes " + strconv.FormatInt(br.start, 10) + "-" + strconv.FormatInt(br.end, 10) + "/" + strconv.FormatInt(res.FileSize, 10)
		}
	}

	// Open the CAS blob before counting so a missing/corrupt blob is refused
	// (unified 404) without consuming a hit or bytes.
	rc, oe := h.core.Files().OpenBlob(res.BlobSHA256)
	if oe != nil {
		h.unifiedNotFound(w, r, "SV_SHR301", res.ShareID)
		return
	}
	defer func() { _ = rc.Close() }()

	// Count the delivery atomically before any byte is written. HEAD, 304,
	// 416 and error responses never reach this point.
	if method == http.MethodGet {
		hit, he := h.core.CountShareHit(ctx, filesShareHitInput(r, token, status, length))
		if he != nil {
			if !isShareRefusal(he.Code) {
				errors.WriteHTTP(w, he)
				return
			}
			h.unifiedNotFound(w, r, he.Code, "")
			return
		}
		res = hit
		etag = `"` + res.BlobSHA256 + `"`
	}

	hdr := w.Header()
	hdr.Set("Content-Type", ct)
	hdr.Set("Content-Disposition", cd)
	hdr.Set("Accept-Ranges", "bytes")
	hdr.Set("ETag", etag)
	if res.ModTime > 0 {
		hdr.Set("Last-Modified", time.Unix(res.ModTime, 0).UTC().Format(http.TimeFormat))
	}
	hdr.Set("Content-Length", strconv.FormatInt(length, 10))
	if contentRange != "" {
		hdr.Set("Content-Range", contentRange)
	}
	w.WriteHeader(status)
	if method == http.MethodHead || length == 0 {
		return
	}
	if start > 0 {
		if _, serr := rc.Seek(start, io.SeekStart); serr != nil {
			return
		}
	}
	_, _ = io.CopyN(w, rc, length)
}

func filesShareHitInput(r *http.Request, token string, status int, length int64) files.ShareHitInput {
	return files.ShareHitInput{
		Token: token, Method: r.Method, Status: status, SegLen: length,
		RemoteAddr: r.RemoteAddr, XForwardedFor: r.Header.Values("X-Forwarded-For"),
		CFConnectingIP: r.Header.Get("CF-Connecting-IP"), UserAgent: r.UserAgent(),
	}
}

// unifiedNotFound renders every share refusal (SV_SHR301 not found, 302
// expired, 303 revoked, 304 hits/bytes exceeded) as the exact same 404 body:
// the catalog SV_SHR301 JSON bytes. The real distinction goes to the audit
// log only.
func (h *handler) unifiedNotFound(w http.ResponseWriter, r *http.Request, code, shareID string) {
	if code == "" {
		code = "SV_SHR301"
	}
	h.core.RecordShareAccessDenied(r.Context(), code, shareID)
	errors.WriteHTTP(w, errors.New("SV_SHR301"))
}

func isShareRefusal(code string) bool {
	switch code {
	case "SV_SHR301", "SV_SHR302", "SV_SHR303", "SV_SHR304":
		return true
	}
	return false
}

// shareInlineAllowed reports whether the file may be served with
// Content-Disposition: inline. Only images (never SVG), video, audio and
// strictly allowed text (text/plain) qualify; HTML/XHTML/SVG/XML/JS/CSS and
// every other binary type is forced to attachment.
func shareInlineAllowed(name, mimeType string) bool {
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

// sanitizeFilename removes path separators and every control character
// (including CR/LF) from a download name and falls back to "download".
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

// contentDisposition builds the RFC 6266 / RFC 5987 header value with both an
// ASCII fallback filename and filename*=UTF-8”... (CR/LF already removed).
func contentDisposition(disposition, name string) string {
	clean := sanitizeFilename(name)
	return disposition + `; filename="` + asciiFilename(clean) + `"; filename*=UTF-8''` + rfc5987Escape(clean)
}

// rfc5987Escape percent-encodes a UTF-8 filename for filename*=UTF-8”... .
func rfc5987Escape(s string) string {
	esc := url.PathEscape(s)
	// url.PathEscape keeps some sub-delims that stay valid attr-char; it
	// encodes everything that could break the header (quotes, spaces, CR/LF).
	return strings.ReplaceAll(esc, "+", "%2B")
}

func notModified(r *http.Request, etag string, modTime int64) bool {
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" {
		for _, part := range strings.Split(inm, ",") {
			tag := strings.TrimSpace(part)
			if tag == "*" {
				return true
			}
			tag = strings.TrimPrefix(tag, "W/")
			if tag == etag {
				return true
			}
		}
		return false
	}
	if ims := strings.TrimSpace(r.Header.Get("If-Modified-Since")); ims != "" && modTime > 0 {
		if t, err := http.ParseTime(ims); err == nil {
			return !time.Unix(modTime, 0).UTC().Truncate(time.Second).After(t.UTC())
		}
	}
	return false
}

type byteRange struct {
	start, end, length int64
	ok                 bool
	unsatisfiable      bool
}

// parseByteRange parses one "bytes=start-end" / "bytes=start-" / "bytes=-n"
// Range header. Malformed or multi-range headers are ignored (serve full
// 200); a syntactically valid range beyond the file is unsatisfiable (416).
func parseByteRange(header string, size int64) byteRange {
	h := strings.TrimSpace(header)
	if h == "" || !strings.HasPrefix(strings.ToLower(h), "bytes=") {
		return byteRange{}
	}
	spec := strings.TrimSpace(h[len("bytes="):])
	if spec == "" || strings.Contains(spec, ",") {
		return byteRange{}
	}
	i := strings.IndexByte(spec, '-')
	if i < 0 {
		return byteRange{}
	}
	startStr := strings.TrimSpace(spec[:i])
	endStr := strings.TrimSpace(spec[i+1:])
	if startStr == "" {
		n, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil || n <= 0 {
			return byteRange{}
		}
		if size == 0 {
			return byteRange{unsatisfiable: true}
		}
		if n > size {
			n = size
		}
		return byteRange{start: size - n, end: size - 1, length: n, ok: true}
	}
	start, err := strconv.ParseInt(startStr, 10, 64)
	if err != nil || start < 0 {
		return byteRange{}
	}
	if start >= size {
		return byteRange{unsatisfiable: true}
	}
	if endStr == "" {
		return byteRange{start: start, end: size - 1, length: size - start, ok: true}
	}
	end, err := strconv.ParseInt(endStr, 10, 64)
	if err != nil || end < start {
		return byteRange{}
	}
	if end >= size {
		end = size - 1
	}
	return byteRange{start: start, end: end, length: end - start + 1, ok: true}
}
