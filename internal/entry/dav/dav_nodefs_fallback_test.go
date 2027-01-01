package dav

import (
	"net/http"
	"strings"
	"testing"
)

// TestE5DAVNodeMountOfflineFallback verifies the production wiring policy for
// Node mounts (audit D-10): with no live NodeFS bridge the files service
// reports NodeFSConnected() == false and /dav/nodes/... keeps the spec v0.1
// §2.7 offline behavior: declared mounts are listed, their contents stay
// empty, and a direct GET below a mount is 503 SV_SYS901.
func TestE5DAVNodeMountOfflineFallback(t *testing.T) {
	off := newDAVEnv(t)
	if off.files.NodeFSConnected() {
		t.Fatalf("NodeFSConnected() = true without a NodeFS bridge")
	}
	// /dav/nodes lists the nodes that declare mounts.
	rec := off.do("PROPFIND", "/dav/nodes/", off.alice(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus || !strings.Contains(rec.Body.String(), "node_ok") || !strings.Contains(rec.Body.String(), "node_hidden") {
		t.Fatalf("PROPFIND /dav/nodes/ = %d %s", rec.Code, rec.Body.String())
	}
	// The mount directory is listed as an empty collection.
	rec = off.do("PROPFIND", "/dav/nodes/node_ok/c/", off.alice(), nil, map[string]string{"Depth": "1"})
	if rec.Code != http.StatusMultiStatus || strings.Contains(rec.Body.String(), "notes.txt") {
		t.Fatalf("offline mount PROPFIND = %d %s, want an empty collection", rec.Code, rec.Body.String())
	}
	// A direct GET of a Node file fails closed with the offline 503.
	rec = off.do(http.MethodGet, "/dav/nodes/node_ok/c/notes.txt", off.alice(), nil, nil)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"code":"SV_SYS901"`) {
		t.Fatalf("offline node GET = %d %s, want 503 SV_SYS901", rec.Code, rec.Body.String())
	}
	// With a bridge wired the policy reports live.
	live := newDAVEnv(t, func(o *davEnvOpts) { o.nodeFS = seedNodeEntries() })
	if !live.files.NodeFSConnected() {
		t.Fatalf("NodeFSConnected() = false with a NodeFS bridge wired")
	}
}
