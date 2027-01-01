package consoleentry

import (
	"net/http"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/oauth"
	"github.com/SuzumeMCP/server/internal/store"
)

func TestConsoleDAVAppPasswords(t *testing.T) {
	e := newAdminEnv(t)
	ls, _ := e.login()

	// Issue an app password for the Console session principal (default).
	rec := e.do(http.MethodPost, PathDAVAppPasswords, `{"label":"laptop"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusCreated {
		t.Fatalf("issue = %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("issue Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
	issued := decodeBody(t, rec)
	id, _ := issued["id"].(string)
	password, _ := issued["password"].(string)
	if id == "" || password == "" {
		t.Fatalf("issue body = %s", rec.Body.String())
	}
	if issued["username"] != testAdminNm || issued["scope"] != "dav.read" || issued["audience"] != "dav" ||
		issued["token_type"] != "static_bearer" || issued["label"] != "laptop" || issued["active"] != true {
		t.Fatalf("issue fields = %s", rec.Body.String())
	}
	if issued["principal_id"] != testAdminID {
		t.Fatalf("principal_id = %v, want %s", issued["principal_id"], testAdminID)
	}

	// List: the password/plaintext token is never returned again.
	rec = e.do(http.MethodGet, PathDAVAppPasswords, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), password) {
		t.Fatalf("list leaked the plaintext app password: %s", rec.Body.String())
	}
	list, _ := decodeBody(t, rec)["app_passwords"].([]any)
	if len(list) != 1 {
		t.Fatalf("list = %s", rec.Body.String())
	}
	first := list[0].(map[string]any)
	if first["id"] != id || first["label"] != "laptop" || first["username"] != testAdminNm {
		t.Fatalf("list entry = %v", first)
	}
	if _, has := first["password"]; has {
		t.Fatalf("list entry carries password: %v", first)
	}

	// The issued password authenticates /dav/ through core.AuthenticateDAV and
	// carries the dav.read scope only.
	out := e.core.AuthenticateDAV(e.ctx, testAdminNm, password, "203.0.113.77")
	if out.Err != nil || out.Identity.PrincipalID != testAdminID || out.Identity.Scope != "dav.read" {
		t.Fatalf("AuthenticateDAV = %+v", out)
	}
	// It is not an API/board/MCP token: audiences other than dav cannot use it.
	if _, e2 := e.oauth.VerifyAPIToken(e.ctx, password, oauth.DPoPInput{}); e2 == nil {
		t.Fatalf("a DAV app password was accepted by VerifyAPIToken")
	}

	// Validation failures.
	rec = e.do(http.MethodPost, PathDAVAppPasswords, `{"expires_in_sec":30}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusBadRequest || errorCodeFrom(t, rec.Body.String()) != "SV_REQ102" {
		t.Fatalf("short ttl = %d %s, want 400 SV_REQ102", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodPost, PathDAVAppPasswords, `{"principal_id":"owner_missing"}`, ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "CO_RES301" {
		t.Fatalf("unknown principal = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// Revoke: active=false and revoked_at set; the password stops working.
	rec = e.do(http.MethodDelete, PathDAVAppPasswords+"/"+id, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body.String())
	}
	rev := decodeBody(t, rec)
	if rev["active"] != false || rev["revoked_at"] == nil {
		t.Fatalf("revoke body = %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), password) {
		t.Fatalf("revoke response leaked the plaintext password")
	}
	if out := e.core.AuthenticateDAV(e.ctx, testAdminNm, password, "203.0.113.77"); out.Err == nil || out.Err.Code != "SV_OAU201" {
		t.Fatalf("revoked app password still authenticates: %+v", out)
	}
	// Revoking again is idempotent; unknown ids and non-DAV tokens are 404.
	rec = e.do(http.MethodDelete, PathDAVAppPasswords+"/"+id, "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("second revoke = %d %s", rec.Code, rec.Body.String())
	}
	rec = e.do(http.MethodDelete, PathDAVAppPasswords+"/tok_does_not_exist", "", ls.secureHeaders(), ls.cookie)
	if rec.Code != http.StatusNotFound || errorCodeFrom(t, rec.Body.String()) != "CO_RES301" {
		t.Fatalf("revoke unknown = %d %s, want 404 CO_RES301", rec.Code, rec.Body.String())
	}

	// Audit records exist and never contain the plaintext password.
	var issuedAudit, revokedAudit int
	if err := e.st.WithDomainTx(e.ctx, func(tx *store.DomainTx) error {
		return tx.Query(e.ctx, `SELECT action, COALESCE(detail_json,'') FROM audit_logs WHERE action IN (?, ?)`, []any{audit.ActionDAVAppPasswordIssued, audit.ActionDAVAppPasswordRevoked}, func(scan func(dest ...any) error) error {
			var action, detail string
			if err := scan(&action, &detail); err != nil {
				return err
			}
			if strings.Contains(detail, password) {
				t.Errorf("audit detail leaked the plaintext password")
			}
			switch action {
			case audit.ActionDAVAppPasswordIssued:
				issuedAudit++
			case audit.ActionDAVAppPasswordRevoked:
				revokedAudit++
			}
			return nil
		})
	}); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if issuedAudit != 1 || revokedAudit != 2 {
		t.Errorf("audit counts issued=%d revoked=%d, want 1/2", issuedAudit, revokedAudit)
	}

	// A Console session (cookie) cannot reach /console/v0/dav/app-passwords
	// without the session; anonymous requests are refused.
	rec = e.do(http.MethodGet, PathDAVAppPasswords, "", header{})
	if rec.Code == http.StatusOK {
		t.Fatalf("anonymous app-password list succeeded")
	}
}
