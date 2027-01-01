package files

import (
	"io"
	"testing"
)

// PR-E4: screenshot area helpers and read-only virtual-tree access. The
// screenshot bytes stay in the dedicated area (never in CAS blobs), are
// reachable by name through /server/screenshots/<node_id>/<name>, and any
// traversal / cross-node attempt fails closed with SV_FIL101.
func TestScreenshotAreaLookupDAVAndDelete(t *testing.T) {
	e := newTestEnv(t)
	img := []byte("\x89PNG\r\n\x1a\nsuzume-screenshot-image")
	m, er := e.svc.SaveScreenshot(e.ctx, "node_s", "shot1.png", img)
	if er != nil {
		t.Fatalf("SaveScreenshot: %v", er)
	}
	if got, want := ScreenshotPublicPath(m), "/server/screenshots/node_s/shot1.png"; got != want {
		t.Fatalf("ScreenshotPublicPath = %q, want %q", got, want)
	}
	if got := ScreenshotMimeType(m.Name); got != "image/png" {
		t.Fatalf("ScreenshotMimeType = %q", got)
	}

	// Lookup by (node_id, sha) and by (node_id, name).
	bySHA, ok, er := e.svc.ScreenshotByNodeSHA(e.ctx, "node_s", m.SHA256)
	if er != nil || !ok || bySHA.Name != "shot1.png" {
		t.Fatalf("ScreenshotByNodeSHA = %+v ok=%v err=%v", bySHA, ok, er)
	}
	byName, ok, er := e.svc.ScreenshotByName(e.ctx, "node_s", "shot1.png")
	if er != nil || !ok || byName.SHA256 != m.SHA256 {
		t.Fatalf("ScreenshotByName = %+v ok=%v err=%v", byName, ok, er)
	}
	if _, ok, er := e.svc.ScreenshotByName(e.ctx, "node_other", "shot1.png"); er != nil || ok {
		t.Fatalf("a screenshot must not resolve under another node: ok=%v err=%v", ok, er)
	}

	// ReadScreenshot returns the bytes and refreshes the LRU timestamp.
	e.clock.Advance(5_000_000_000)
	data, rm, er := e.svc.ReadScreenshot(e.ctx, "node_s", m.SHA256)
	if er != nil || string(data) != string(img) {
		t.Fatalf("ReadScreenshot = %q (%v)", data, er)
	}
	if rm.LastAccessedAt <= m.LastAccessedAt {
		t.Fatalf("ReadScreenshot did not refresh last_accessed_at: %d <= %d", rm.LastAccessedAt, m.LastAccessedAt)
	}

	// The read-only virtual tree exposes the area only through DAV helpers.
	for _, dir := range []string{"/server", "/server/screenshots", "/server/screenshots/node_s"} {
		if ent, exists, de := e.svc.DAVStat(e.ctx, dir); de != nil || !exists || !ent.IsDir {
			t.Fatalf("DAVStat(%s) = %+v exists=%v err=%v, want dir", dir, ent, exists, de)
		}
	}
	ent, exists, de := e.svc.DAVStat(e.ctx, "/server/screenshots/node_s/shot1.png")
	if de != nil || !exists || ent.IsDir || ent.Size != int64(len(img)) || ent.SHA256 != m.SHA256 || ent.MimeType != "image/png" {
		t.Fatalf("DAVStat screenshot = %+v exists=%v err=%v", ent, exists, de)
	}
	if _, exists, _ := e.svc.DAVStat(e.ctx, "/server/screenshots/node_other/shot1.png"); exists {
		t.Fatal("DAVStat cross-node screenshot must not exist")
	}
	if _, exists, _ := e.svc.DAVStat(e.ctx, "/server/screenshots/node_s/../node_s/shot1.png"); exists {
		t.Fatal("DAVStat traversal path must not exist")
	}
	rc, oe := e.svc.DAVOpen(e.ctx, ent)
	if oe != nil {
		t.Fatalf("DAVOpen: %v", oe)
	}
	gotOpen, rerr := io.ReadAll(rc)
	_ = rc.Close()
	if rerr != nil || string(gotOpen) != string(img) {
		t.Fatalf("DAVOpen bytes = %q (%v)", gotOpen, rerr)
	}
	if list, ok, le := e.svc.DAVList(e.ctx, "/server/screenshots"); le != nil || !ok || len(list) != 1 || list[0].Name != "node_s" || !list[0].IsDir {
		t.Fatalf("DAVList /server/screenshots = %+v ok=%v err=%v", list, ok, le)
	}
	if list, ok, le := e.svc.DAVList(e.ctx, "/server/screenshots/node_s"); le != nil || !ok || len(list) != 1 || list[0].Name != "shot1.png" {
		t.Fatalf("DAVList /server/screenshots/node_s = %+v ok=%v err=%v", list, ok, le)
	}

	// Delete removes both the bytes and the metadata; a second delete is not found.
	del, ok, der := e.svc.DeleteScreenshot(e.ctx, "node_s", m.SHA256)
	if der != nil || !ok || del.Name != "shot1.png" {
		t.Fatalf("DeleteScreenshot = %+v ok=%v err=%v", del, ok, der)
	}
	if _, ok, der := e.svc.DeleteScreenshot(e.ctx, "node_s", m.SHA256); der != nil || ok {
		t.Fatalf("second DeleteScreenshot ok=%v err=%v, want not found", ok, der)
	}
	if list, _ := e.svc.ScreenshotList(e.ctx); len(list) != 0 {
		t.Fatalf("screenshots after delete = %+v", list)
	}
	if _, exists, _ := e.svc.DAVStat(e.ctx, "/server/screenshots/node_s/shot1.png"); exists {
		t.Fatal("deleted screenshot still resolves")
	}
}

// PR-E4: path traversal and cross-node names are refused with SV_FIL101 in
// SaveScreenshot and ParseScreenshotPath.
func TestScreenshotPathTraversalRejected(t *testing.T) {
	e := newTestEnv(t)
	bad := []struct{ node, name string }{
		{"node_s", "../evil.png"},
		{"node_s", "sub/evil.png"},
		{"node_s", `..\\evil.png`},
		{"node_s", "a/../../evil.png"},
		{"node_s", ""},
		{"node_s", ".."},
		{"node_s", "evil.png."},
		{"../node_x", "evil.png"},
		{"node_s/../node_x", "evil.png"},
		{"node_x/", "evil.png"},
		{"", "evil.png"},
	}
	for _, tc := range bad {
		if _, er := e.svc.SaveScreenshot(e.ctx, tc.node, tc.name, []byte("x")); er == nil || er.Code != "SV_FIL101" {
			t.Errorf("SaveScreenshot(%q, %q) = %v, want SV_FIL101", tc.node, tc.name, er)
		}
	}
	for _, p := range []string{
		"/server/screenshots/node_s/../../etc/passwd",
		"/server/screenshots/node_s/%2e%2e/evil.png",
		"/server/screenshots/node_s/sub/evil.png",
		"/server/screenshots/../evil.png",
		"/server/docs/note.txt",
		"/nodes/node_s/a.png",
	} {
		if _, _, _, er := ParseScreenshotPath(p); er == nil || er.Code != "SV_FIL101" {
			t.Errorf("ParseScreenshotPath(%q) = %v, want SV_FIL101", p, er)
		}
	}
	if node, name, ok, er := ParseScreenshotPath("/server/screenshots/node_s/shot.png"); er != nil || !ok || node != "node_s" || name != "shot.png" {
		t.Fatalf("ParseScreenshotPath valid = %q %q ok=%v err=%v", node, name, ok, er)
	}
}
