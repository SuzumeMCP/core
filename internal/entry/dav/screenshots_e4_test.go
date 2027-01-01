package dav

import (
	"net/http"
	"strings"
	"testing"
)

// PR-E4: the read-only screenshot area /server/screenshots/<node_id>/<name> is
// exposed through /dav/ under the same server_file.read authorization as the
// rest of /server: a principal granted /server/** reads the image, a principal
// without a grant covering the screenshot path is refused with 403 SV_DAV201
// and does not see it in a PROPFIND listing.
func TestDAVScreenshotAreaReadPermission(t *testing.T) {
	e := newDAVEnv(t)
	img := []byte("\x89PNG\r\n\x1a\ndav-screenshot-bytes")
	meta, er := e.files.SaveScreenshot(e.ctx, "node_ok", "shot-e4.png", img)
	if er != nil {
		t.Fatalf("SaveScreenshot: %v", er)
	}
	target := "/dav/server/screenshots/node_ok/shot-e4.png"

	// Allowed principal (alice: server_file.read /server/**) reads the image.
	rec := e.do(http.MethodGet, target, e.alice(), nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != string(img) {
		t.Fatalf("alice GET screenshot = %d %q, want 200 with image bytes", rec.Code, rec.Body.String())
	}
	// The screenshot is listed for the allowed principal.
	rec = e.do("PROPFIND", "/dav/server/screenshots/node_ok/", e.alice(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "shot-e4.png") {
		t.Fatalf("alice PROPFIND screenshots = %d %s", rec.Code, rec.Body.String())
	}

	// Denied principal (bob: server_file.read only on /server/docs/**) cannot
	// read the screenshot: 403 SV_DAV201 whose detail leaks neither the path nor
	// the node id.
	rec = e.do(http.MethodGet, target, e.bob(), nil, nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "SV_DAV201") {
		t.Fatalf("bob GET screenshot = %d %s, want 403 SV_DAV201", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "shot-e4.png") || strings.Contains(rec.Body.String(), "node_ok") {
		t.Fatalf("denied response leaked path or node id: %s", rec.Body.String())
	}
	// The denied principal also cannot list the screenshot area.
	rec = e.do("PROPFIND", "/dav/server/screenshots/node_ok/", e.bob(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "shot-e4.png") {
		t.Fatalf("bob PROPFIND screenshots = %d %s, want 403 without entries", rec.Code, rec.Body.String())
	}

	// After deletion the allowed principal gets 404.
	if _, ok, de := e.files.DeleteScreenshot(e.ctx, meta.NodeID, meta.SHA256); de != nil || !ok {
		t.Fatalf("DeleteScreenshot: ok=%v err=%v", ok, de)
	}
	rec = e.do(http.MethodGet, target, e.alice(), nil, nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("alice GET deleted screenshot = %d %s, want 404", rec.Code, rec.Body.String())
	}
}
