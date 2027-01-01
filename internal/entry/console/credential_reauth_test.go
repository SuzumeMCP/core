package consoleentry

import (
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SuzumeMCP/server/internal/consoleauth"
)

// F-01 (Q8①): the Console credential and MFA routes are gated by a single-use
// reauth token. The four enrollment routes (webauthn register begin/finish,
// totp enroll begin/finish) require action_scope keys.manage with
// target_id "new"; credential delete/disable require
// action_scope admin.credential.manage with target_id = {id}.
//
// Every one of the six routes is driven over HTTP and checked for:
//
//	1. no X-Suzume-Reauth header                          -> 403 CO_AUT202
//	2. reauth token of another single-use scope           -> 403 CO_AUT202
//	3. reauth token of a reusable scope                   -> 403 CO_AUT202
//	4. reauth token of the right scope, wrong target_id   -> 403 CO_AUT202
//	5. right scope + right target_id                      -> 2xx (handler reached)
//	6. the same single-use token presented again          -> 403 CO_AUT202
//
// and GET /console/v0/auth/credentials answers 200 with the session alone.

type reauthMatrixFixture struct {
	*consoleEnv
	ls            *loginState
	secret        []byte
	totpID        string
	deleteCredID  string
	disableCredID string

	waChallengeID string
	waChallenge   string
	waAuth        *softAuth

	totpChallengeID string
	totpSecret      []byte
}

type reauthRouteCase struct {
	name        string
	method      string
	path        func(fx *reauthMatrixFixture) string
	scope       string
	target      func(fx *reauthMatrixFixture) string
	wrongTarget func(fx *reauthMatrixFixture) string
	// body is evaluated for each request so TOTP codes follow the fake clock.
	body func(fx *reauthMatrixFixture) string
	// prepare runs once before the matrix (e.g. a begin call whose challenge
	// the finish route needs).
	prepare func(t *testing.T, fx *reauthMatrixFixture)
	// wantSuccess is a substring the 2xx response body must contain.
	wantSuccess string
}

func TestCredentialRoutesRequireSingleUseReauth(t *testing.T) {
	e := newEnv(t, nil)
	secret := randomSecret(t)
	totpID := "totp_01JQZ0000000000000000001"
	e.seedTOTP(totpID, secret)
	ls := e.loginWithTOTP(secret)
	sess := &consoleauth.SessionInfo{
		ID:          ls.body["session"].(map[string]any)["id"].(string),
		PrincipalID: testAdminID,
	}

	// Two extra device keys act as the credentials that the delete and
	// disable routes may remove without tripping the last-credential guard.
	register := func(label string) string {
		t.Helper()
		_, spki := deviceKey(t)
		dk, f := e.svc.RegisterDeviceKey(e.ctx, sess, label, consoleauth.AlgDeviceDPoP, spki)
		if f != nil {
			t.Fatalf("RegisterDeviceKey(%s): %v", label, f)
		}
		return dk.ID
	}
	fx := &reauthMatrixFixture{
		consoleEnv:    e,
		ls:            ls,
		secret:        secret,
		totpID:        totpID,
		deleteCredID:  register("delete-me"),
		disableCredID: register("disable-me"),
	}

	// GET /console/v0/auth/credentials is read-only: the session is enough and
	// an X-Suzume-Reauth header is neither required nor consumed.
	rec := e.do(http.MethodGet, PathCredentials, "", nil, ls.cookie)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), totpID) {
		t.Fatalf("GET credentials without reauth = %d %s, want 200 with the seeded credential", rec.Code, rec.Body.String())
	}
	bogus := ls.secureHeaders()
	bogus[consoleauth.ReauthHeaderName] = "not-a-real-reauth-token"
	rec = e.do(http.MethodGet, PathCredentials, "", bogus, ls.cookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET credentials with stray header = %d %s, want 200", rec.Code, rec.Body.String())
	}

	const newTarget = "new"
	cases := []reauthRouteCase{
		{
			name:        "POST /auth/webauthn/register/begin",
			method:      http.MethodPost,
			path:        func(*reauthMatrixFixture) string { return PathWebAuthnRegBegin },
			scope:       consoleauth.ScopeKeysManage,
			target:      func(*reauthMatrixFixture) string { return newTarget },
			wrongTarget: func(*reauthMatrixFixture) string { return "other" },
			body:        func(*reauthMatrixFixture) string { return `{"name":"matrix-passkey"}` },
			wantSuccess: `"challenge_id"`,
		},
		{
			name:        "POST /auth/webauthn/register/finish",
			method:      http.MethodPost,
			path:        func(*reauthMatrixFixture) string { return PathWebAuthnRegFinish },
			scope:       consoleauth.ScopeKeysManage,
			target:      func(*reauthMatrixFixture) string { return newTarget },
			wrongTarget: func(*reauthMatrixFixture) string { return "other" },
			prepare: func(t *testing.T, fx *reauthMatrixFixture) {
				t.Helper()
				tok := fx.reauth(fx.ls, fx.secret, consoleauth.ScopeKeysManage, newTarget)
				rec := fx.do(http.MethodPost, PathWebAuthnRegBegin, `{"name":"matrix-passkey"}`, withReauth(fx.ls, tok), fx.ls.cookie)
				if rec.Code != http.StatusOK {
					t.Fatalf("prepare webauthn register begin = %d %s", rec.Code, rec.Body.String())
				}
				var begin struct {
					ChallengeID string `json:"challenge_id"`
					PublicKey   struct {
						Challenge string `json:"challenge"`
					} `json:"publicKey"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &begin); err != nil || begin.ChallengeID == "" || begin.PublicKey.Challenge == "" {
					t.Fatalf("prepare webauthn register begin body = %s", rec.Body.String())
				}
				fx.waChallengeID = begin.ChallengeID
				fx.waChallenge = begin.PublicKey.Challenge
				fx.waAuth = newSoftAuth(t)
			},
			body: func(fx *reauthMatrixFixture) string {
				return fmt.Sprintf(`{"challenge_id":%q,"credential":%s,"name":"matrix-passkey"}`,
					fx.waChallengeID, fx.waAuth.registration(fx.waChallenge))
			},
			wantSuccess: `"type":"webauthn"`,
		},
		{
			name:        "POST /auth/totp/enroll/begin",
			method:      http.MethodPost,
			path:        func(*reauthMatrixFixture) string { return PathTOTPEnrollBegin },
			scope:       consoleauth.ScopeKeysManage,
			target:      func(*reauthMatrixFixture) string { return newTarget },
			wrongTarget: func(*reauthMatrixFixture) string { return "other" },
			body:        func(*reauthMatrixFixture) string { return `{}` },
			wantSuccess: `"otpauth_uri"`,
		},
		{
			name:        "POST /auth/totp/enroll/finish",
			method:      http.MethodPost,
			path:        func(*reauthMatrixFixture) string { return PathTOTPEnrollFinish },
			scope:       consoleauth.ScopeKeysManage,
			target:      func(*reauthMatrixFixture) string { return newTarget },
			wrongTarget: func(*reauthMatrixFixture) string { return "other" },
			prepare: func(t *testing.T, fx *reauthMatrixFixture) {
				t.Helper()
				tok := fx.reauth(fx.ls, fx.secret, consoleauth.ScopeKeysManage, newTarget)
				rec := fx.do(http.MethodPost, PathTOTPEnrollBegin, `{}`, withReauth(fx.ls, tok), fx.ls.cookie)
				if rec.Code != http.StatusOK {
					t.Fatalf("prepare totp enroll begin = %d %s", rec.Code, rec.Body.String())
				}
				var begin struct {
					ChallengeID string `json:"challenge_id"`
					Secret      string `json:"secret"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &begin); err != nil || begin.ChallengeID == "" || begin.Secret == "" {
					t.Fatalf("prepare totp enroll begin body = %s", rec.Body.String())
				}
				sec, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(begin.Secret)
				if err != nil || len(sec) == 0 {
					t.Fatalf("prepare totp enroll secret %q: %v", begin.Secret, err)
				}
				fx.totpChallengeID = begin.ChallengeID
				fx.totpSecret = sec
			},
			body: func(fx *reauthMatrixFixture) string {
				return fmt.Sprintf(`{"challenge_id":%q,"code":%q}`, fx.totpChallengeID, totpAt(fx.totpSecret, fx.clock.Now()))
			},
			wantSuccess: `"type":"totp"`,
		},
		{
			name:        "DELETE /auth/credentials/{id}",
			method:      http.MethodDelete,
			path:        func(fx *reauthMatrixFixture) string { return "/console/v0/auth/credentials/" + fx.deleteCredID },
			scope:       consoleauth.ScopeAdminCredentialManage,
			target:      func(fx *reauthMatrixFixture) string { return fx.deleteCredID },
			wrongTarget: func(fx *reauthMatrixFixture) string { return fx.totpID },
			body:        func(*reauthMatrixFixture) string { return "" },
			wantSuccess: `"status":"deleted"`,
		},
		{
			name:   "POST /auth/credentials/{id}/disable",
			method: http.MethodPost,
			path: func(fx *reauthMatrixFixture) string {
				return "/console/v0/auth/credentials/" + fx.disableCredID + "/disable"
			},
			scope:       consoleauth.ScopeAdminCredentialManage,
			target:      func(fx *reauthMatrixFixture) string { return fx.disableCredID },
			wrongTarget: func(fx *reauthMatrixFixture) string { return fx.totpID },
			body:        func(*reauthMatrixFixture) string { return `{}` },
			wantSuccess: `"status":"disabled"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx.consoleEnv.t = t
			if tc.prepare != nil {
				tc.prepare(t, fx)
			}
			path := tc.path(fx)
			body := tc.body(fx)
			wantTarget := tc.target(fx)
			wantCode := func(rec *httptest.ResponseRecorder) {
				t.Helper()
				if rec.Code != http.StatusForbidden || errorCode(t, rec) != "CO_AUT202" {
					t.Fatalf("%s %s = %d %s, want 403 CO_AUT202", tc.method, path, rec.Code, rec.Body.String())
				}
			}

			// 1. No reauth token -> 403 CO_AUT202.
			wantCode(e.do(tc.method, path, body, ls.secureHeaders(), ls.cookie))

			// 2. A valid single-use token belonging to another scope -> 403 CO_AUT202.
			otherSingle := e.reauth(ls, secret, consoleauth.ScopeOAuthDecide, "req_other")
			wantCode(e.do(tc.method, path, body, withReauth(ls, otherSingle), ls.cookie))

			// 3. A valid reusable-scope token -> 403 CO_AUT202.
			reusable := e.reauth(ls, secret, consoleauth.ScopeSettingsWrite, "")
			wantCode(e.do(tc.method, path, body, withReauth(ls, reusable), ls.cookie))

			// 4. Right scope but a different target_id -> 403 CO_AUT202.
			wrongTargetTok := e.reauth(ls, secret, tc.scope, tc.wrongTarget(fx))
			wantCode(e.do(tc.method, path, body, withReauth(ls, wrongTargetTok), ls.cookie))

			// 5. Right scope + right target_id -> the handler runs (2xx).
			good := e.reauth(ls, secret, tc.scope, wantTarget)
			body = tc.body(fx) // recompute against the current fake clock
			rec := e.do(tc.method, path, body, withReauth(ls, good), ls.cookie)
			if rec.Code < 200 || rec.Code > 299 {
				t.Fatalf("%s %s with valid reauth = %d %s, want 2xx", tc.method, path, rec.Code, rec.Body.String())
			}
			if tc.wantSuccess != "" && !strings.Contains(rec.Body.String(), tc.wantSuccess) {
				t.Fatalf("%s %s with valid reauth body = %s, want %q", tc.method, path, rec.Body.String(), tc.wantSuccess)
			}

			// 6. The single-use token is spent: presenting it again -> 403 CO_AUT202.
			wantCode(e.do(tc.method, path, body, withReauth(ls, good), ls.cookie))
		})
	}
}
