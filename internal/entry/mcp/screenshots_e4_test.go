package mcpentry

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/jobs"
	"github.com/SuzumeMCP/server/internal/store"
)

// PR-E4: the MCP screenshot tool enqueues std.desktop.screenshot; when the
// Node delivers the image through /content and posts a succeeded result, the
// Server stores it with files.SaveScreenshot under the dedicated
// /server/screenshots/<node_id>/<sha256>.png area and the job carries the
// stored path (screenshot_path). The read-only screenshot path is readable
// only by a principal whose grants cover it (default deny).
func TestScreenshotJobSavesAndReadPermission(t *testing.T) {
	e := newMCPEnv(t)
	ctx := e.ctx

	// 1) MCP screenshot tool → queued std.desktop.screenshot job.
	rec, env := e.modernCall("ai_1", "screenshot", map[string]any{"node_id": e.nodeID}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("screenshot tool: %d %s", rec.Code, rec.Body.String())
	}
	var queued struct {
		Status string `json:"status"`
		Job    struct {
			ID        string `json:"id"`
			Operation string `json:"operation"`
			State     string `json:"state"`
		} `json:"job"`
	}
	parseToolJSON(t, env, &queued)
	if queued.Status != "queued" || queued.Job.Operation != "std.desktop.screenshot" || queued.Job.ID == "" {
		t.Fatalf("screenshot enqueue = %+v", queued)
	}

	// 2) Node side: deliver → ack → PUT /content → POST /result succeeded.
	batch, de := e.jobs.Deliver(ctx, e.nodeID)
	if de != nil || len(batch.Jobs) != 1 || batch.Jobs[0].ID != queued.Job.ID {
		t.Fatalf("Deliver = %+v (%v)", batch, de)
	}
	if _, ae := e.jobs.Ack(ctx, e.nodeID, queued.Job.ID, jobs.AckInput{Accepted: true}); ae != nil {
		t.Fatalf("Ack: %v", ae)
	}
	img := []byte("\x89PNG\r\n\x1a\nsuzume-e4-screenshot-image-bytes-0123456789")
	sum := sha256.Sum256(img)
	sha := hex.EncodeToString(sum[:])
	if _, ce := e.jobs.ContentPut(ctx, e.nodeID, queued.Job.ID,
		jobs.NodeRange{Start: 0, End: int64(len(img)) - 1, Total: int64(len(img))}, img); ce != nil {
		t.Fatalf("ContentPut: %v", ce)
	}
	result := fmt.Sprintf(`{"state":"succeeded","live":false,"capture_id":"cap_e4","width":8,"height":8,"size":%d,"sha256":"sha256:%s","mime_type":"image/png","actual_capture_mode":"gdi"}`, len(img), sha)
	if re := e.jobs.Result(ctx, e.nodeID, queued.Job.ID, []byte(result)); re != nil {
		t.Fatalf("Result: %v", re)
	}

	// 3) SaveScreenshot ran in the production path.
	metas, se := e.core.Files().ScreenshotList(ctx)
	if se != nil || len(metas) != 1 {
		t.Fatalf("ScreenshotList = %+v (%v), want 1 stored screenshot", metas, se)
	}
	m := metas[0]
	if m.NodeID != e.nodeID || m.SHA256 != sha || m.Name != sha+".png" || m.Size != int64(len(img)) {
		t.Fatalf("stored screenshot meta = %+v", m)
	}
	wantPath := "/server/screenshots/" + e.nodeID + "/" + sha + ".png"
	if got := files.ScreenshotPublicPath(m); got != wantPath {
		t.Fatalf("ScreenshotPublicPath = %q, want %q", got, wantPath)
	}
	// The image is not in the CAS blobs (dedicated screenshot area quota).
	if st, ste := e.core.Files().Stats(ctx); ste != nil || st.BlobBytes != 0 || st.ScreenshotCount != 1 || st.ScreenshotBytes != int64(len(img)) {
		t.Fatalf("stats after screenshot = %+v (%v)", st, ste)
	}

	// 4) The job view and job_get carry the stored path.
	jv, je := e.core.GetJob(ctx, queued.Job.ID)
	if je != nil || jv == nil || jv.ScreenshotPath != wantPath {
		t.Fatalf("GetJob screenshot_path = %+v (%v), want %q", jv, je, wantPath)
	}
	rec, env = e.modernCall("ai_1", "job_get", map[string]any{"job_id": queued.Job.ID}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("job_get: %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		State          string `json:"state"`
		ScreenshotPath string `json:"screenshot_path"`
	}
	parseToolJSON(t, env, &got)
	if got.State != "succeeded" || got.ScreenshotPath != wantPath {
		t.Fatalf("job_get = %+v, want screenshot_path %q", got, wantPath)
	}

	// 5) Read permission: ai_1 holds server_file.read on /server/** → allowed.
	rec, env = e.modernCall("ai_1", "file_read", map[string]any{"path": wantPath}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("file_read screenshot as ai_1: %d %s", rec.Code, rec.Body.String())
	}
	var fr struct {
		Path          string `json:"path"`
		MimeType      string `json:"mime_type"`
		SHA256        string `json:"sha256"`
		Size          int64  `json:"size"`
		Length        int    `json:"length"`
		ContentBase64 string `json:"content_base64"`
	}
	parseToolJSON(t, env, &fr)
	raw, berr := base64.StdEncoding.DecodeString(fr.ContentBase64)
	if berr != nil || !bytes.Equal(raw, img) {
		t.Fatalf("file_read screenshot bytes = %q (%v)", raw, berr)
	}
	if fr.Path != wantPath || fr.MimeType != "image/png" || fr.SHA256 != sha || fr.Size != int64(len(img)) || fr.Length != len(img) {
		t.Fatalf("file_read screenshot = %+v", fr)
	}
	// Byte-range read returns only the requested window.
	rec, env = e.modernCall("ai_1", "file_read", map[string]any{"path": wantPath, "offset": 4, "length": 6}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("file_read range: %d %s", rec.Code, rec.Body.String())
	}
	var frRange struct {
		Offset        int64  `json:"offset"`
		Length        int    `json:"length"`
		EOF           bool   `json:"eof"`
		ContentBase64 string `json:"content_base64"`
	}
	parseToolJSON(t, env, &frRange)
	rawRange, _ := base64.StdEncoding.DecodeString(frRange.ContentBase64)
	if !bytes.Equal(rawRange, img[4:10]) || frRange.Offset != 4 || frRange.Length != 6 || frRange.EOF {
		t.Fatalf("file_read range = %+v %q", frRange, rawRange)
	}
	// file_stat resolves the screenshot entry from the read-only tree.
	rec, env = e.modernCall("ai_1", "file_stat", map[string]any{"path": wantPath}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("file_stat screenshot: %d %s", rec.Code, rec.Body.String())
	}
	var fst struct {
		Path  string `json:"path"`
		IsDir bool   `json:"is_dir"`
		Size  int64  `json:"size"`
	}
	parseToolJSON(t, env, &fst)
	if fst.IsDir || fst.Size != int64(len(img)) || fst.Path != wantPath {
		t.Fatalf("file_stat screenshot = %+v", fst)
	}

	// 6) No grant on the screenshot path → default deny (SV_AUT201).
	for _, who := range []string{"ai_2", "ai_no"} {
		rec, env = e.modernCall(who, "file_read", map[string]any{"path": wantPath}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("file_read screenshot as %s HTTP %d", who, rec.Code)
		}
		if code := toolErrorCode(t, env); code != "SV_AUT201" {
			t.Fatalf("file_read screenshot as %s error = %s, want SV_AUT201", who, code)
		}
	}

	// 7) An explicit grant covers only its own node path: a grant for another
	// node's screenshot directory does not open this node's screenshots.
	now := e.clock.Now().Unix()
	g, changed, gerr := e.st.PutPrincipalGrants(ctx, store.PrincipalGrants{
		PrincipalID: "ai_no",
		RulesJSON:   `[{"resource":"server_file.read","pattern":"/server/screenshots/node_other/**","effect":"allow"}]`,
		UpdatedAt:   now,
	}, `"1"`)
	if gerr != nil || !changed {
		t.Fatalf("PutPrincipalGrants(other node): changed=%v err=%v", changed, gerr)
	}
	_, env = e.modernCall("ai_no", "file_read", map[string]any{"path": wantPath}, nil)
	if code := toolErrorCode(t, env); code != "SV_AUT201" {
		t.Fatalf("cross-node grant read error = %s, want SV_AUT201", code)
	}
	// Granting this node's screenshot directory allows the read.
	if _, changed, gerr := e.st.PutPrincipalGrants(ctx, store.PrincipalGrants{
		PrincipalID: "ai_no",
		RulesJSON:   `[{"resource":"server_file.read","pattern":"/server/screenshots/` + e.nodeID + `/**","effect":"allow"}]`,
		UpdatedAt:   now,
	}, g.ETag); gerr != nil || !changed {
		t.Fatalf("PutPrincipalGrants(own node): changed=%v err=%v", changed, gerr)
	}
	rec, env = e.modernCall("ai_no", "file_read", map[string]any{"path": wantPath}, nil)
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("file_read screenshot with scoped grant: %d %s", rec.Code, rec.Body.String())
	}
	var fr2 struct {
		ContentBase64 string `json:"content_base64"`
	}
	parseToolJSON(t, env, &fr2)
	if raw2, _ := base64.StdEncoding.DecodeString(fr2.ContentBase64); !bytes.Equal(raw2, img) {
		t.Fatalf("scoped grant read bytes mismatch")
	}

	// 8) Traversal out of the screenshot area is refused (SV_FIL101).
	_, env = e.modernCall("ai_1", "file_read", map[string]any{"path": "/server/screenshots/" + e.nodeID + "/../../etc/passwd"}, nil)
	if code := toolErrorCode(t, env); code != "SV_FIL101" {
		t.Fatalf("traversal file_read error = %s, want SV_FIL101", code)
	}

	// 9) A missing screenshot name under the granted area is SV_FIL301.
	_, env = e.modernCall("ai_1", "file_read", map[string]any{"path": "/server/screenshots/" + e.nodeID + "/missing.png"}, nil)
	if code := toolErrorCode(t, env); code != "SV_FIL301" {
		t.Fatalf("missing screenshot error = %s, want SV_FIL301", code)
	}
}

// PR-E4: a failed screenshot job stores nothing and exposes no path.
func TestScreenshotJobFailedStoresNothing(t *testing.T) {
	e := newMCPEnv(t)
	ctx := e.ctx
	_, env := e.modernCall("ai_1", "screenshot", map[string]any{"node_id": e.nodeID}, nil)
	var queued struct {
		Job struct {
			ID string `json:"id"`
		} `json:"job"`
	}
	parseToolJSON(t, env, &queued)
	if _, de := e.jobs.Deliver(ctx, e.nodeID); de != nil {
		t.Fatalf("Deliver: %v", de)
	}
	if _, ae := e.jobs.Ack(ctx, e.nodeID, queued.Job.ID, jobs.AckInput{Accepted: true}); ae != nil {
		t.Fatalf("Ack: %v", ae)
	}
	if re := e.jobs.Result(ctx, e.nodeID, queued.Job.ID, []byte(`{"state":"failed","error":{"code":"OPS708"}}`)); re != nil {
		t.Fatalf("Result: %v", re)
	}
	if metas, _ := e.core.Files().ScreenshotList(ctx); len(metas) != 0 {
		t.Fatalf("failed screenshot job stored %+v", metas)
	}
	rec, env := e.modernCall("ai_1", "job_get", map[string]any{"job_id": queued.Job.ID}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("job_get HTTP %d", rec.Code)
	}
	var raw map[string]any
	text := toolText(t, env)
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		t.Fatalf("job_get not JSON: %v", err)
	}
	if _, has := raw["screenshot_path"]; has {
		t.Fatalf("failed screenshot job exposed screenshot_path: %s", text)
	}
}
