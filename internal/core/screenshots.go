package core

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/files"
	"github.com/SuzumeMCP/server/internal/jobs"
)

// PR-E4: screenshot (画面ログ) wiring.
//
//   - When a std.desktop.screenshot job result is accepted and the Node has
//     delivered the image via /content, the jobs result hook calls
//     files.SaveScreenshot: the bytes are stored under the dedicated
//     /server/screenshots/<node_id>/<name> area (separate quota and LRU) and
//     the job view exposes the stored path as screenshot_path.
//   - The Console API lists, reads and deletes stored screenshots
//     (GET /console/v0/screenshots, GET/DELETE /console/v0/screenshots/{id}).
//   - The screenshot area is read through the unified virtual tree
//     (/server/screenshots/<node_id>/<name>) after the same authz check as
//     every other /server path (server_file.read, default deny).

// ScreenshotView is the Console representation of one stored screenshot.
type ScreenshotView struct {
	ID             string `json:"id"`
	SHA256         string `json:"sha256"`
	NodeID         string `json:"node_id"`
	Name           string `json:"name"`
	Path           string `json:"path"`
	MimeType       string `json:"mime_type"`
	Size           int64  `json:"size"`
	CreatedAt      int64  `json:"created_at"`
	LastAccessedAt int64  `json:"last_accessed_at"`
}

// ScreenshotDetail is the single-screenshot Console response: the metadata
// plus the stored image bytes (base64).
type ScreenshotDetail struct {
	ScreenshotView
	ContentBase64 string `json:"content_base64"`
}

// ScreenshotID is the opaque Console resource id of a stored screenshot. It
// is unique per (node_id, sha256) and contains no caller-controlled text.
func ScreenshotID(m files.ScreenshotMeta) string {
	return m.NodeID + "_" + m.SHA256
}

func screenshotViewOf(m files.ScreenshotMeta) ScreenshotView {
	return ScreenshotView{
		ID: ScreenshotID(m), SHA256: m.SHA256, NodeID: m.NodeID, Name: m.Name,
		Path: files.ScreenshotPublicPath(m), MimeType: files.ScreenshotMimeType(m.Name),
		Size: m.Size, CreatedAt: m.CreatedAt, LastAccessedAt: m.LastAccessedAt,
	}
}

func (a *App) requireScreenshots() (*files.Service, *errors.Error) {
	if a.files == nil {
		return nil, notWired("files service")
	}
	return a.files, nil
}

// ListScreenshots returns every stored screenshot, newest access first
// (GET /console/v0/screenshots).
func (a *App) ListScreenshots(ctx context.Context) ([]ScreenshotView, *errors.Error) {
	fsvc, e := a.requireScreenshots()
	if e != nil {
		return nil, e
	}
	metas, le := fsvc.ScreenshotList(ctx)
	if le != nil {
		return nil, le
	}
	out := make([]ScreenshotView, 0, len(metas))
	for _, m := range metas {
		out = append(out, screenshotViewOf(m))
	}
	return out, nil
}

// GetScreenshot returns one stored screenshot with its image bytes
// (GET /console/v0/screenshots/{id}). The read refreshes the LRU timestamp.
func (a *App) GetScreenshot(ctx context.Context, id string) (*ScreenshotDetail, *errors.Error) {
	fsvc, e := a.requireScreenshots()
	if e != nil {
		return nil, e
	}
	meta, found, fe := a.findScreenshot(ctx, fsvc, id)
	if fe != nil {
		return nil, fe
	}
	if !found {
		return nil, errors.New("CO_RES301").WithDetail("screenshot does not exist")
	}
	data, meta, re := fsvc.ReadScreenshot(ctx, meta.NodeID, meta.SHA256)
	if re != nil {
		if re.Code == "SV_FIL301" {
			return nil, errors.New("CO_RES301").WithDetail("screenshot does not exist")
		}
		return nil, re
	}
	d := &ScreenshotDetail{ScreenshotView: screenshotViewOf(meta), ContentBase64: base64.StdEncoding.EncodeToString(data)}
	return d, nil
}

// DeleteScreenshot removes one stored screenshot immediately and records the
// mandatory audit entry. A missing screenshot is CO_RES301 (404). The
// screenshots.delete reauth scope is enforced by the Console entry.
func (a *App) DeleteScreenshot(ctx context.Context, actor Actor, id string) *errors.Error {
	fsvc, e := a.requireScreenshots()
	if e != nil {
		return e
	}
	meta, found, fe := a.findScreenshot(ctx, fsvc, id)
	if fe != nil {
		return fe
	}
	if !found {
		return errors.New("CO_RES301").WithDetail("screenshot does not exist")
	}
	deleted, ok, de := fsvc.DeleteScreenshot(ctx, meta.NodeID, meta.SHA256)
	if de != nil {
		return de
	}
	if !ok {
		return errors.New("CO_RES301").WithDetail("screenshot does not exist")
	}
	a.recordAudit(ctx, actor, audit.ActionScreenshotDeleted, "screenshot", id, audit.OutcomeSuccess, map[string]any{
		"node_id": deleted.NodeID, "sha256": deleted.SHA256, "name": deleted.Name,
		"path": files.ScreenshotPublicPath(deleted), "size": deleted.Size,
	})
	return nil
}

func (a *App) findScreenshot(ctx context.Context, fsvc *files.Service, id string) (files.ScreenshotMeta, bool, *errors.Error) {
	if strings.TrimSpace(id) == "" || len(id) > 256 {
		return files.ScreenshotMeta{}, false, nil
	}
	metas, e := fsvc.ScreenshotList(ctx)
	if e != nil {
		return files.ScreenshotMeta{}, false, e
	}
	for _, m := range metas {
		if ScreenshotID(m) == id {
			return m, true, nil
		}
	}
	return files.ScreenshotMeta{}, false, nil
}

// ---------------------------------------------------------------- job wiring

type screenshotResultInfo struct {
	SHA256   string
	MimeType string
}

// parseScreenshotResult extracts the content digest and image MIME type from
// a std.desktop.screenshot result (SNP output schema: sha256 is
// "sha256:<hex>").
func parseScreenshotResult(raw json.RawMessage) (screenshotResultInfo, bool) {
	if len(raw) == 0 {
		return screenshotResultInfo{}, false
	}
	var doc struct {
		SHA256   string `json:"sha256"`
		MimeType string `json:"mime_type"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return screenshotResultInfo{}, false
	}
	sha := strings.ToLower(strings.TrimSpace(doc.SHA256))
	sha = strings.TrimPrefix(sha, "sha256:")
	if !validSHA256Hex(sha) {
		return screenshotResultInfo{}, false
	}
	return screenshotResultInfo{SHA256: sha, MimeType: strings.ToLower(strings.TrimSpace(doc.MimeType))}, true
}

func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// screenshotExt maps the result mime_type to the stored file extension.
func screenshotExt(mimeType string) string {
	switch mimeType {
	case "image/png":
		return ".png"
	case "image/jpeg":
		return ".jpg"
	case "image/webp":
		return ".webp"
	}
	return ".bin"
}

// saveJobScreenshot is called from the jobs result hook after a Node result
// has been accepted. For a succeeded, non-live std.desktop.screenshot job
// whose content the Node delivered, it stores the image through
// files.SaveScreenshot as /server/screenshots/<node_id>/<sha256>.<ext>.
// The stored name is derived only from the verified content digest and the
// result MIME type, so no Node-supplied text reaches the path.
func (a *App) saveJobScreenshot(ctx context.Context, nodeID, jobID, state string) {
	if a.jobs == nil || a.files == nil || state != jobs.ResultSucceeded {
		return
	}
	v, e := a.jobs.Job(ctx, jobID)
	if e != nil || v == nil {
		return
	}
	if v.Operation != "std.desktop.screenshot" || v.Live || v.ResultState != jobs.ResultSucceeded {
		return
	}
	info, ok := parseScreenshotResult(v.Result)
	if !ok {
		return
	}
	if v.NodeID != "" {
		nodeID = v.NodeID
	}
	if nodeID == "" || v.ContentTotalBytes <= 0 || v.ContentReceivedBytes < v.ContentTotalBytes {
		return
	}
	if v.ContentSHA256 == "" || !strings.EqualFold(v.ContentSHA256, info.SHA256) {
		return
	}
	data, ce := a.jobs.ReceivedContentUpTo(ctx, jobID, a.files.ScreenshotByteQuota())
	if ce != nil {
		if a.log != nil {
			a.log.Warn("core: screenshot content could not be read", "job_id", jobID, "code", ce.Code)
		}
		return
	}
	if hexSHA256(data) != info.SHA256 {
		if a.log != nil {
			a.log.Warn("core: screenshot content digest mismatch", "job_id", jobID)
		}
		return
	}
	name := info.SHA256 + screenshotExt(info.MimeType)
	if _, se := a.files.SaveScreenshot(ctx, nodeID, name, data); se != nil {
		if a.log != nil {
			a.log.Warn("core: screenshot save failed", "job_id", jobID, "code", se.Code)
		}
	}
}

// extendJobView adds the stored screenshot path to a finished screenshot job
// view (for job_get and the Console job endpoints). The path is resolved from
// the screenshot area itself, so it survives restarts and is absent when the
// image was not stored (failed job, missing content, quota exceeded).
func (a *App) extendJobView(ctx context.Context, v *jobs.JobView) {
	if v == nil || a.files == nil || v.Operation != "std.desktop.screenshot" || v.Live {
		return
	}
	if v.ResultState != jobs.ResultSucceeded {
		return
	}
	info, ok := parseScreenshotResult(v.Result)
	if !ok {
		return
	}
	meta, found, e := a.files.ScreenshotByNodeSHA(ctx, v.NodeID, info.SHA256)
	if e != nil || !found {
		return
	}
	v.ScreenshotPath = files.ScreenshotPublicPath(meta)
}

// mcpFileReadScreenshot serves the MCP file_read tool for a path inside the
// read-only screenshot area. The caller has already passed the
// server_file.read authz check (grants are default-deny). Bytes are returned
// base64 encoded (images are binary); line-based reads are refused.
func (a *App) mcpFileReadScreenshot(ctx context.Context, norm string, offset, length int64, hasOff, hasLen, lineMode bool) (any, *errors.Error) {
	nodeID, name, ok, pe := files.ParseScreenshotPath(norm)
	if pe != nil {
		return nil, pe
	}
	if !ok {
		return nil, errors.New("SV_FIL101").WithDetail("invalid screenshot path")
	}
	if lineMode {
		return nil, errors.New("SV_REQ102").WithDetail("line_start/line_count are not available for screenshots; use offset/length")
	}
	meta, found, se := a.files.ScreenshotByName(ctx, nodeID, name)
	if se != nil {
		return nil, se
	}
	if !found {
		return nil, errors.New("SV_FIL301").WithDetail("file does not exist")
	}
	data, meta, re := a.files.ReadScreenshot(ctx, meta.NodeID, meta.SHA256)
	if re != nil {
		if re.Code == "SV_FIL301" {
			return nil, errors.New("SV_FIL301").WithDetail("file does not exist")
		}
		return nil, re
	}
	size := int64(len(data))
	const maxReadWindow int64 = 8 << 20
	window := int64(1 << 20)
	if hasLen {
		window = length
	}
	if offset > size {
		offset = size
	}
	if window > maxReadWindow {
		window = maxReadWindow
	}
	if offset >= maxReadWindow {
		window = 0
	} else if window > maxReadWindow-offset {
		window = maxReadWindow - offset
	}
	var slice []byte
	if window > 0 && offset < size {
		end := offset + window
		if end > size {
			end = size
		}
		slice = data[offset:end]
	}
	return map[string]any{
		"path": files.ScreenshotPublicPath(meta), "size": size, "mime_type": files.ScreenshotMimeType(meta.Name),
		"sha256": meta.SHA256, "offset": offset, "length": len(slice),
		"eof": offset+int64(len(slice)) >= size, "encoding": string(files.EncodingBase64),
		"content_base64": base64.StdEncoding.EncodeToString(slice),
	}, nil
}
