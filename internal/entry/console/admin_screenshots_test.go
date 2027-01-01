package consoleentry

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/store"
)

// PR-E4: Console API for the screenshot (画面ログ) area.
//
//	GET    /console/v0/screenshots        list (session cookie / device key)
//	GET    /console/v0/screenshots/{id}   detail + image bytes
//	DELETE /console/v0/screenshots/{id}   immediate delete: reauth
//	                                      screenshots.delete, audit mandatory
//
// Cookie session is required (no cookie 401 CO_AUT205, Bearer 403
// CO_AUT201, unsafe methods need the CSRF/Origin headers like every other
// Console route), and a missing resource is 404.
func TestConsoleScreenshotsAPI(t *testing.T) {
	e := newAdminEnv(t)
	ls, secret := e.login()
	ctx := e.ctx

	img := []byte("\x89PNG\r\n\x1a\nconsole-screenshot-bytes")
	m, er := e.files.SaveScreenshot(ctx, "node_r1", "shot-a.png", img)
	if er != nil {
		t.Fatalf("SaveScreenshot: %v", er)
	}
	id := m.NodeID + "_" + m.SHA256
	path := "/console/v0/screenshots/" + id
	wantVirtual := "/server/screenshots/node_r1/shot-a.png"

	// --- authentication: no cookie → 401 CO_AUT205 -------------------------
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, PathScreenshots, ""},
		{http.MethodGet, path, ""},
		{http.MethodDelete, path, ""},
	} {
		rec := e.do(tc.method, tc.path, tc.body, nil)
		if rec.Code != http.StatusUnauthorized || errorCodeFrom(t, rec.Body.String()) != "CO_AUT205" {
			t.Errorf("%s %s without cookie = %d %s, want 401 CO_AUT205", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	// A Bearer token never reaches the Console API → 403 CO_AUT201.
	now := e.clock.Now().Unix()
	rawToken := "ai-screenshot-token-0123456789abcdef"
	if err := e.st.InsertToken(ctx, store.Token{
		ID: "tok_01JQZ00000000000000000091", TokenHash: testSHA256Hex(rawToken),
		TokenType: store.TokenTypeAccess, PrincipalID: testAdminID, Audience: "mcp",
		Scope: "mcp", IssuedAt: now, ExpiresAt: now + 3600,
	}); err != nil {
		t.Fatalf("InsertToken: %v", err)
	}
	rec := e.do(http.MethodGet, PathScreenshots, "", header{"Authorization": "Bearer " + rawToken})
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT201" {
		t.Fatalf("GET screenshots with Bearer = %d %s, want 403 CO_AUT201", rec.Code, rec.Body.String())
	}

	// --- GET list ----------------------------------------------------------
	rec = e.do(http.MethodGet, PathScreenshots, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET screenshots = %d %s", rec.Code, rec.Body.String())
	}
	body := decodeBody(t, rec)
	list, _ := body["screenshots"].([]any)
	if len(list) != 1 {
		t.Fatalf("GET screenshots list = %s, want 1 item", rec.Body.String())
	}
	item, _ := list[0].(map[string]any)
	if item["id"] != id || item["path"] != wantVirtual || item["node_id"] != "node_r1" || item["mime_type"] != "image/png" {
		t.Fatalf("screenshot list item = %v", item)
	}
	if _, leaked := item["content_base64"]; leaked {
		t.Fatalf("screenshot list must not inline the image bytes: %v", item)
	}

	// --- GET detail (+ image bytes) ---------------------------------------
	rec = e.do(http.MethodGet, "/console/v0/screenshots/"+id, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET screenshot detail = %d %s", rec.Code, rec.Body.String())
	}
	detail := decodeBody(t, rec)
	if detail["id"] != id || detail["path"] != wantVirtual || detail["sha256"] != m.SHA256 {
		t.Fatalf("screenshot detail = %v", detail)
	}
	raw, berr := base64.StdEncoding.DecodeString(detail["content_base64"].(string))
	if berr != nil || string(raw) != string(img) {
		t.Fatalf("screenshot detail image = %q (%v)", raw, berr)
	}
	// Unknown id → 404.
	rec = e.do(http.MethodGet, "/console/v0/screenshots/node_x_"+strings.Repeat("0", 64), "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "CO_RES301" {
		t.Fatalf("GET unknown screenshot = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// --- DELETE: reauth screenshots.delete ---------------------------------
	// Missing reauth header → 403 CO_AUT202.
	rec = e.do(http.MethodDelete, path, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("DELETE screenshot without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	// Reauth token of another scope → 403 CO_AUT202.
	wrong := e.reauth(ls, secret, consoleauth.ScopeFilesForceDelete, "")
	rec = e.do(http.MethodDelete, path, "", withReauth(ls, wrong), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("DELETE screenshot with other scope = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	// Correct scope → 200 and the screenshot is gone.
	tok := e.reauth(ls, secret, consoleauth.ScopeScreenshotsDelete, "")
	rec = e.do(http.MethodDelete, path, "", withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["status"] != "deleted" || decodeBody(t, rec)["id"] != id {
		t.Fatalf("DELETE screenshot with reauth = %d %s", rec.Code, rec.Body.String())
	}
	if list, _ := e.files.ScreenshotList(ctx); len(list) != 0 {
		t.Fatalf("screenshots after delete = %+v", list)
	}
	// Re-deleting the same id → 404.
	rec = e.do(http.MethodDelete, path, "", withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "CO_RES301" {
		t.Fatalf("re-delete screenshot = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}
	// Deleting a never-existing id → 404.
	rec = e.do(http.MethodDelete, "/console/v0/screenshots/node_r1_"+strings.Repeat("a", 64), "", withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "CO_RES301" {
		t.Fatalf("delete unknown screenshot = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// --- audit record for the deletion ------------------------------------
	var deletedAudit bool
	rows, err := e.st.ListAuditLogs(ctx, 500)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	for _, row := range rows {
		if row.Action == audit.ActionScreenshotDeleted && row.TargetID == id && row.TargetType == "screenshot" &&
			row.Outcome == audit.OutcomeSuccess && row.ActorType == audit.ActorOwner {
			deletedAudit = true
			if !strings.Contains(row.DetailJSON, m.SHA256) || !strings.Contains(row.DetailJSON, "node_r1") {
				t.Fatalf("screenshot.deleted audit detail = %s", row.DetailJSON)
			}
		}
	}
	if !deletedAudit {
		t.Fatalf("no screenshot.deleted audit row for %s", id)
	}
}
