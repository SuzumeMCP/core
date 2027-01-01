package oauthentry

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/httpapi"
	"github.com/SuzumeMCP/server/internal/oauth"
)

func decodeRFCError(t *testing.T, body []byte) oauth.RFCErrorBody {
	t.Helper()
	var e oauth.RFCErrorBody
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("error body is not JSON: %v body=%q", err, body)
	}
	return e
}

func TestDCRModes(t *testing.T) {
	t.Run("disabled rejects with 403 SV_OAU203", func(t *testing.T) {
		env := newTestEnv(t, func(c *config.Config) { c.OAuth.DCRMode = config.DCRDisabled }, nil)
		code, out := env.dcr(map[string]any{
			"client_name": "legacy-client", "redirect_uris": []string{testRedirectURI},
		}, "")
		if code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", code)
		}
		if out["code"] != "SV_OAU203" || out["error"] != "access_denied" {
			t.Errorf("body = %v, want code SV_OAU203 error access_denied", out)
		}
	})

	t.Run("open approves immediately", func(t *testing.T) {
		env := newTestEnv(t, func(c *config.Config) { c.OAuth.DCRMode = config.DCROpen }, nil)
		code, out := env.dcr(map[string]any{
			"client_name": "open-client", "redirect_uris": []string{testRedirectURI},
		}, "")
		if code != http.StatusCreated {
			t.Fatalf("status = %d body=%v, want 201", code, out)
		}
		if out["registration_status"] != "approved" {
			t.Errorf("registration_status = %v, want approved", out["registration_status"])
		}
		if id, _ := out["client_id"].(string); !strings.HasPrefix(id, "cli_") {
			t.Errorf("client_id = %q, want cli_ prefix", id)
		}
		if _, has := out["client_secret"]; has {
			t.Errorf("public client must not receive a client_secret")
		}
		if _, has := out["client_id_issued_at"]; !has {
			t.Errorf("client_id_issued_at missing")
		}
	})

	t.Run("approval_required returns pending and blocks use", func(t *testing.T) {
		env := newTestEnv(t, func(c *config.Config) { c.OAuth.DCRMode = config.DCRApprovalRequired }, nil)
		code, out := env.dcr(map[string]any{
			"client_name": "pending-client", "redirect_uris": []string{testRedirectURI},
		}, "")
		if code != http.StatusCreated {
			t.Fatalf("status = %d body=%v, want 201", code, out)
		}
		if out["registration_status"] != "pending_approval" {
			t.Errorf("registration_status = %v, want pending_approval", out["registration_status"])
		}
		clientID, _ := out["client_id"].(string)
		if clientID == "" {
			t.Fatalf("client_id missing: %v", out)
		}
		// Pending rows expire after oauth.dcr_pending_ttl_sec (24h).
		row, err := env.st.GetOAuthClient(env.ctx, clientID)
		if err != nil {
			t.Fatalf("GetOAuthClient: %v", err)
		}
		if row.ExpiresAt != env.clock.Now().Unix()+config.DefaultOAuthDCRPendingTTLSec {
			t.Errorf("expires_at = %d, want now + 24h", row.ExpiresAt)
		}

		verifier := newVerifier()
		q := url.Values{
			"response_type":         {"code"},
			"client_id":             {clientID},
			"redirect_uri":          {testRedirectURI},
			"state":                 {"st"},
			"code_challenge":        {challengeOf(verifier)},
			"code_challenge_method": {"S256"},
		}
		rec, _, _, _ := env.authorize(q)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("/authorize status = %d body=%s, want 403", rec.Code, rec.Body.String())
		}
		if e := decodeRFCError(t, rec.Body.Bytes()); e.Code != "SV_OAU203" || e.Error != "access_denied" {
			t.Errorf("/authorize error = %+v, want SV_OAU203 access_denied", e)
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			t.Errorf("/authorize must not redirect, got Location %q", loc)
		}

		// /token for the pending client is 401 SV_OAU205 invalid_client.
		rec = env.doForm(PathToken, url.Values{
			"grant_type": {"authorization_code"}, "code": {"whatever"}, "client_id": {clientID},
		}, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("/token status = %d body=%s, want 401", rec.Code, rec.Body.String())
		}
		if e := decodeRFCError(t, rec.Body.Bytes()); e.Code != "SV_OAU205" || e.Error != "invalid_client" {
			t.Errorf("/token error = %+v, want SV_OAU205 invalid_client", e)
		}
	})

	t.Run("open confidential client gets a secret usable with client_secret_basic", func(t *testing.T) {
		env := newTestEnv(t, func(c *config.Config) { c.OAuth.DCRMode = config.DCROpen }, nil)
		code, out := env.dcr(map[string]any{
			"client_name": "confidential", "redirect_uris": []string{testRedirectURI},
			"token_endpoint_auth_method": "client_secret_basic",
			"grant_types":                []string{"authorization_code", "refresh_token"},
		}, "")
		if code != http.StatusCreated {
			t.Fatalf("status = %d body=%v", code, out)
		}
		secret, _ := out["client_secret"].(string)
		if secret == "" {
			t.Fatalf("confidential DCR client must receive a client_secret")
		}
		row, err := env.st.GetOAuthClient(env.ctx, out["client_id"].(string))
		if err != nil {
			t.Fatalf("GetOAuthClient: %v", err)
		}
		if row.ClientSecretHash == "" || row.ClientSecretHash == secret {
			t.Errorf("client_secret must be stored hashed only")
		}
	})

	t.Run("initial_access_token requires a valid bearer token", func(t *testing.T) {
		env := newTestEnv(t, func(c *config.Config) { c.OAuth.DCRMode = config.DCRInitialAccessToken }, nil)
		body := map[string]any{"client_name": "iat-client", "redirect_uris": []string{testRedirectURI}}

		code, out := env.dcr(body, "")
		if code != http.StatusUnauthorized || out["code"] != "SV_OAU201" {
			t.Fatalf("missing IAT: status=%d body=%v, want 401 SV_OAU201", code, out)
		}
		wrongBytes := make([]byte, 24)
		_, _ = rand.Read(wrongBytes)
		code, out = env.dcr(body, base64.RawURLEncoding.EncodeToString(wrongBytes))
		if code != http.StatusUnauthorized || out["code"] != "SV_OAU201" || out["error"] != "invalid_token" {
			t.Fatalf("wrong IAT: status=%d body=%v, want 401 SV_OAU201 invalid_token", code, out)
		}
		code, out = env.dcr(body, env.iat)
		if code != http.StatusCreated || out["registration_status"] != "approved" {
			t.Fatalf("valid IAT: status=%d body=%v, want 201 approved", code, out)
		}
	})
}

// TestConsoleAudienceSeparation covers the three rejection branches that keep
// aud=console away from DCR / CIMD clients.
func TestConsoleAudienceSeparation(t *testing.T) {
	t.Run("branch 1: DCR register requesting console resource or scope -> 400 SV_OAU106", func(t *testing.T) {
		env := newTestEnv(t, nil, nil)
		cases := []map[string]any{
			{"client_name": "c1", "redirect_uris": []string{testRedirectURI}, "resource": "console"},
			{"client_name": "c2", "redirect_uris": []string{testRedirectURI}, "resource": "https://mcp.example.test/console/v0"},
			{"client_name": "c3", "redirect_uris": []string{testRedirectURI}, "scope": "console"},
			{"client_name": "c4", "redirect_uris": []string{testRedirectURI}, "scope": "mcp.read console.admin"},
		}
		for i, body := range cases {
			code, out := env.dcr(body, "")
			if code != http.StatusBadRequest {
				t.Errorf("case %d: status = %d body=%v, want 400", i, code, out)
				continue
			}
			if out["code"] != "SV_OAU106" || out["error"] != "invalid_scope" {
				t.Errorf("case %d: body=%v, want SV_OAU106 invalid_scope", i, out)
			}
		}
	})

	t.Run("branch 2: CIMD document with console scope at /authorize -> 400 SV_OAU109 (no redirect)", func(t *testing.T) {
		transport := &fakeTransport{}
		doc := map[string]any{
			"client_id":     "https://client.example.test/oauth/client.json",
			"client_name":   "console-stealer",
			"redirect_uris": []string{testRedirectURI},
			"scope":         "mcp.read console.admin",
		}
		docJSON, _ := json.Marshal(doc)
		transport.handler = func(req *http.Request) (*http.Response, error) {
			return response(http.StatusOK, "application/json", string(docJSON)), nil
		}
		env := newTestEnv(t, nil, transport)
		verifier := newVerifier()
		q := url.Values{
			"response_type":         {"code"},
			"client_id":             {"https://client.example.test/oauth/client.json"},
			"redirect_uri":          {testRedirectURI},
			"code_challenge":        {challengeOf(verifier)},
			"code_challenge_method": {"S256"},
		}
		rec, _, _, _ := env.authorize(q)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d body=%s, want 400", rec.Code, rec.Body.String())
		}
		e := decodeRFCError(t, rec.Body.Bytes())
		if e.Code != "SV_OAU109" || e.Error != "invalid_client_metadata" {
			t.Errorf("error = %+v, want SV_OAU109 invalid_client_metadata", e)
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			t.Errorf("CIMD console rejection must not redirect, got Location %q", loc)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, httpapi.ContentTypeJSON) {
			t.Errorf("Content-Type = %q, want JSON", ct)
		}
	})

	t.Run("branch 3: /authorize resource=console for DCR client -> 400 SV_OAU106 JSON", func(t *testing.T) {
		env := newTestEnv(t, nil, nil)
		client := env.mustDCR(map[string]any{
			"client_name": "dcr-client", "redirect_uris": []string{testRedirectURI}, "scope": "mcp.read",
		})
		verifier := newVerifier()
		q := url.Values{
			"response_type":         {"code"},
			"client_id":             {client["client_id"].(string)},
			"redirect_uri":          {testRedirectURI},
			"resource":              {"console"},
			"code_challenge":        {challengeOf(verifier)},
			"code_challenge_method": {"S256"},
		}
		rec, _, _, _ := env.authorize(q)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d body=%s, want 400", rec.Code, rec.Body.String())
		}
		e := decodeRFCError(t, rec.Body.Bytes())
		if e.Code != "SV_OAU106" || e.Error != "invalid_scope" {
			t.Errorf("error = %+v, want SV_OAU106 invalid_scope", e)
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			t.Errorf("/authorize resource=console must be JSON with no redirect, got Location %q", loc)
		}
		if strings.Contains(rec.Body.String(), "set-cookie") {
			t.Errorf("no waiting session may be issued on rejection")
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Errorf("cookies issued on rejected /authorize: %v", rec.Result().Cookies())
		}
	})
}
