package consoleentry

import (
	"context"
	"net/http"
	"testing"

	"github.com/SuzumeMCP/server/internal/consoleauth"
	"github.com/SuzumeMCP/server/internal/files"
)

func TestConsoleFilesSharesUploads(t *testing.T) {
	e := newAdminEnv(t)
	ls, secret := e.login()
	ctx := context.Background()

	f1, er := e.files.WriteFile(ctx, files.WriteInput{PrincipalID: testAdminID, Path: "/server/docs/a.txt", Content: []byte("v1")})
	if er != nil {
		t.Fatalf("write v1: %v", er)
	}
	f2, er := e.files.WriteFile(ctx, files.WriteInput{PrincipalID: testAdminID, Path: "/server/docs/a.txt", Content: []byte("version two")})
	if er != nil {
		t.Fatalf("write v2: %v", er)
	}

	// GET /console/v0/files/stats
	rec := e.do(http.MethodGet, PathFileStats, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("stats = %d %s", rec.Code, rec.Body.String())
	}
	st := decodeBody(t, rec)
	if st["storage_used_bytes"].(float64) <= 0 || st["storage_max_bytes"].(float64) <= 0 {
		t.Fatalf("stats body = %s", rec.Body.String())
	}

	// GET /console/v0/files
	rec = e.do(http.MethodGet, PathFiles, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("files = %d %s", rec.Code, rec.Body.String())
	}
	if list, _ := decodeBody(t, rec)["files"].([]any); len(list) != 1 {
		t.Fatalf("files list = %s", rec.Body.String())
	}

	// GET /console/v0/files/{id}
	rec = e.do(http.MethodGet, "/console/v0/files/"+f2.ID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["id"] != f2.ID {
		t.Fatalf("file detail = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, "/console/v0/files/file_missing", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "SV_FIL301" {
		t.Fatalf("unknown file = %d %s, want 404 SV_FIL301", rec.Code, rec.Body.String())
	}

	// GET .../versions
	rec = e.do(http.MethodGet, "/console/v0/files/"+f2.ID+"/versions", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("versions = %d %s", rec.Code, rec.Body.String())
	}
	if vs, _ := decodeBody(t, rec)["versions"].([]any); len(vs) != 2 {
		t.Fatalf("versions body = %s", rec.Body.String())
	}

	// POST .../restore restores the older generation as a new version.
	rec = e.do(http.MethodPost, "/console/v0/files/"+f1.ID+"/restore", ``, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore = %d %s", rec.Code, rec.Body.String())
	}
	restored := decodeBody(t, rec)
	if restored["version"].(float64) != 3 || restored["is_latest"] != true || restored["logical_id"] != f1.LogicalID {
		t.Fatalf("restore body = %s", rec.Body.String())
	}

	// Shares: list (token masked) and revoke.
	share, er := e.files.CreateShare(ctx, files.ShareCreateInput{FileID: restored["id"].(string), CreatedBy: testAdminID})
	if er != nil {
		t.Fatalf("CreateShare: %v", er)
	}
	rec = e.do(http.MethodGet, PathShares, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("shares = %d %s", rec.Code, rec.Body.String())
	}
	if shares, _ := decodeBody(t, rec)["shares"].([]any); len(shares) != 1 {
		t.Fatalf("shares body = %s", rec.Body.String())
	} else if _, leaked := shares[0].(map[string]any)["token"]; leaked {
		t.Fatalf("share list leaked token: %s", rec.Body.String())
	}
	rec = e.do(http.MethodDelete, "/console/v0/shares/"+share.ID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["revoked_at"] == nil {
		t.Fatalf("revoke share = %d %s", rec.Code, rec.Body.String())
	}

	// DELETE requires reauth files.force_delete.
	rec = e.do(http.MethodDelete, "/console/v0/files/"+f2.ID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusForbidden || errorCodeFrom(t, rec.Body.String()) != "CO_AUT202" {
		t.Fatalf("delete without reauth = %d %s, want 403 CO_AUT202", rec.Code, rec.Body.String())
	}
	tok := e.reauth(ls, secret, consoleauth.ScopeFilesForceDelete, "")
	rec = e.do(http.MethodDelete, "/console/v0/files/"+f2.ID, "", withReauth(ls, tok), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["status"] != "deleted" {
		t.Fatalf("delete with reauth = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodGet, PathFiles, "", ls.secureHeaders(), ls.cookie)
	if list, _ := decodeBody(t, rec)["files"].([]any); len(list) != 0 {
		t.Fatalf("files after delete = %s", rec.Body.String())
	}

	// Uploads: list and abort.
	up, er := e.files.CreateUpload(ctx, files.UploadCreateInput{PrincipalID: testAdminID, DeclaredSize: 8})
	if er != nil {
		t.Fatalf("CreateUpload: %v", er)
	}
	rec = e.do(http.MethodGet, PathUploads+"?status=open", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("uploads = %d %s", rec.Code, rec.Body.String())
	}
	if ups, _ := decodeBody(t, rec)["uploads"].([]any); len(ups) != 1 {
		t.Fatalf("uploads body = %s", rec.Body.String())
	}
	rec = e.do(http.MethodDelete, "/console/v0/uploads/"+up.ID, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK || decodeBody(t, rec)["status"] != "aborted" {
		t.Fatalf("abort upload = %d %s", rec.Code, rec.Body.String())
	}
}
