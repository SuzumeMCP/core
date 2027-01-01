package oauthentry

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/oauth"
)

const cimdClientURL = "https://client.example.test/oauth/client.json"

func validCIMDDoc() map[string]any {
	return map[string]any{
		"client_id":     cimdClientURL,
		"client_name":   "CIMD Client",
		"redirect_uris": []string{testRedirectURI},
		"scope":         "mcp.read",
	}
}

func cimdTransportWithDoc(doc map[string]any) *fakeTransport {
	raw, _ := json.Marshal(doc)
	return &fakeTransport{handler: func(req *http.Request) (*http.Response, error) {
		return response(http.StatusOK, "application/json", string(raw)), nil
	}}
}

func TestCIMDClientAuthorizeAndTokenFlowWithCache(t *testing.T) {
	transport := cimdTransportWithDoc(validCIMDDoc())
	env := newTestEnv(t, nil, transport)
	verifier := newVerifier()

	q := authorizeQuery(cimdClientURL, testRedirectURI, "cimd-state", verifier, "", "mcp.read")
	rec, requestID, _, cookie := env.authorize(q)
	if rec.Code != http.StatusOK {
		t.Fatalf("CIMD /authorize status = %d body=%s", rec.Code, rec.Body.String())
	}
	if transport.count() != 1 {
		t.Fatalf("CIMD fetch count = %d, want 1", transport.count())
	}
	// The resolved CIMD client is mirrored into oauth_clients as approved cimd.
	row, err := env.st.GetOAuthClient(env.ctx, cimdClientURL)
	if err != nil {
		t.Fatalf("GetOAuthClient(cimd): %v", err)
	}
	if row.RegistrationMethod != "cimd" || row.RegistrationStatus != "approved" || row.IsTrustedConsole {
		t.Errorf("stored CIMD client = %+v", row)
	}

	// Second request within the cache TTL uses the cache (no new fetch).
	rec2, _, _, _ := env.authorize(q)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second CIMD /authorize status = %d", rec2.Code)
	}
	if transport.count() != 1 {
		t.Errorf("CIMD fetch count after cached request = %d, want 1", transport.count())
	}

	// Approve and exchange the authorization code for opaque tokens.
	env.approve(requestID)
	r := env.status(requestID, cookie)
	var st struct {
		Status   string `json:"status"`
		Location string `json:"location"`
	}
	_ = json.Unmarshal(r.Body.Bytes(), &st)
	if st.Status != "approved" {
		t.Fatalf("status = %s body=%s", st.Status, r.Body.String())
	}
	u, _ := url.Parse(st.Location)
	code := u.Query().Get("code")
	tokenRec := env.exchangeCode(code, testRedirectURI, verifier, cimdClientURL, nil)
	if tokenRec.Code != http.StatusOK {
		t.Fatalf("CIMD token status = %d body=%s", tokenRec.Code, tokenRec.Body)
	}
	tok := tokenRec.token(t)
	ac, aerr := env.svc.VerifyAccessToken(env.ctx, tok.AccessToken, "mcp", oauth.DPoPInput{})
	if aerr != nil {
		t.Fatalf("VerifyAccessToken: %v", aerr)
	}
	if ac.ClientID != cimdClientURL {
		t.Errorf("token client_id = %q, want %q", ac.ClientID, cimdClientURL)
	}

	// After the cache TTL the document is fetched again.
	env.clock.Advance(time.Duration(oauth.DefaultCIMDCacheTTLSec+1) * time.Second)
	rec3, _, _, _ := env.authorize(q)
	if rec3.Code != http.StatusOK {
		t.Fatalf("third CIMD /authorize status = %d", rec3.Code)
	}
	if transport.count() != 2 {
		t.Errorf("CIMD fetch count after TTL = %d, want 2", transport.count())
	}
}

func TestCIMDRejections(t *testing.T) {
	verifier := newVerifier()

	t.Run("non-https client_id is rejected with 400 SV_OAU103", func(t *testing.T) {
		env := newTestEnv(t, nil, nil)
		q := authorizeQuery("http://client.example.test/client.json", testRedirectURI, "s", verifier, "", "")
		rec, _, _, _ := env.authorize(q)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d body=%s, want 400", rec.Code, rec.Body.String())
		}
		e := decodeRFCError(t, rec.Body.Bytes())
		if e.Code != "SV_OAU103" || e.Error != "invalid_client" {
			t.Errorf("error = %+v, want SV_OAU103 invalid_client", e)
		}
		if rec.Header().Get("Location") != "" || len(rec.Result().Cookies()) != 0 {
			t.Errorf("rejected CIMD request must not redirect or set cookies")
		}
	})

	t.Run("CIMD disabled by config -> 403 SV_OAU203", func(t *testing.T) {
		env := newTestEnv(t, func(c *config.Config) { c.OAuth.CIMDEnabled = false }, nil)
		q := authorizeQuery(cimdClientURL, testRedirectURI, "s", verifier, "", "")
		rec, _, _, _ := env.authorize(q)
		if rec.Code != http.StatusForbidden || decodeRFCError(t, rec.Body.Bytes()).Code != "SV_OAU203" {
			t.Errorf("disabled CIMD: %d %s, want 403 SV_OAU203", rec.Code, rec.Body.String())
		}
	})

	t.Run("CIMD redirect response is refused -> 400 SV_OAU103", func(t *testing.T) {
		transport := &fakeTransport{handler: func(req *http.Request) (*http.Response, error) {
			resp := response(http.StatusFound, "application/json", "{}")
			resp.Header.Set("Location", "https://evil.example.test/client.json")
			return resp, nil
		}}
		env := newTestEnv(t, nil, transport)
		q := authorizeQuery(cimdClientURL, testRedirectURI, "s", verifier, "", "")
		rec, _, _, _ := env.authorize(q)
		if rec.Code != http.StatusBadRequest || decodeRFCError(t, rec.Body.Bytes()).Code != "SV_OAU103" {
			t.Errorf("redirecting CIMD: %d %s, want 400 SV_OAU103", rec.Code, rec.Body.String())
		}
	})

	t.Run("CIMD fetch failure -> 400 SV_OAU103", func(t *testing.T) {
		transport := &fakeTransport{handler: func(req *http.Request) (*http.Response, error) {
			return response(http.StatusInternalServerError, "text/plain", "boom"), nil
		}}
		env := newTestEnv(t, nil, transport)
		q := authorizeQuery(cimdClientURL, testRedirectURI, "s", verifier, "", "")
		rec, _, _, _ := env.authorize(q)
		if rec.Code != http.StatusBadRequest || decodeRFCError(t, rec.Body.Bytes()).Code != "SV_OAU103" {
			t.Errorf("failed CIMD: %d %s, want 400 SV_OAU103", rec.Code, rec.Body.String())
		}
	})

	t.Run("redirect_uri must match the CIMD document", func(t *testing.T) {
		transport := cimdTransportWithDoc(validCIMDDoc())
		env := newTestEnv(t, nil, transport)
		q := authorizeQuery(cimdClientURL, "https://other.example.test/cb", "s", verifier, "", "")
		rec, _, _, _ := env.authorize(q)
		if rec.Code != http.StatusBadRequest || decodeRFCError(t, rec.Body.Bytes()).Code != "SV_OAU104" {
			t.Errorf("redirect mismatch: %d %s, want 400 SV_OAU104", rec.Code, rec.Body.String())
		}
	})
}
