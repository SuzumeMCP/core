package oauth

import "testing"

func TestEvaluatePhishing(t *testing.T) {
	cases := []struct {
		name     string
		in       PhishingInput
		wantLvl  string
		wantReas []string
	}{
		{
			name: "trusted pre-registered loopback read-only is none",
			in: PhishingInput{
				RegistrationMethod: "pre_registered", Resource: "mcp", Scope: "file_read",
				RedirectHost: "http://127.0.0.1:8787", ClientName: "Office App",
			},
			wantLvl: PhishingNone, wantReas: []string{},
		},
		{
			name: "trusted console client named console-web is not impersonation when loopback",
			in: PhishingInput{
				RegistrationMethod: "pre_registered", Resource: "mcp", Scope: "file_read",
				RedirectHost: "http://localhost:3000", ClientName: "console-web", IsTrustedConsole: true,
			},
			wantLvl: PhishingNone, wantReas: []string{},
		},
		{
			name: "dcr alone is caution",
			in: PhishingInput{
				RegistrationMethod: "dcr", Resource: "mcp", Scope: "file_read",
				RedirectHost: "http://127.0.0.1:8787", ClientName: "Office App",
			},
			wantLvl: PhishingCaution, wantReas: []string{ReasonDynamicRegistration},
		},
		{
			name: "cimd without loopback is danger (two factors)",
			in: PhishingInput{
				RegistrationMethod: "cimd", Resource: "mcp", Scope: "file_read",
				RedirectHost: "https://client.example", ClientName: "Office App",
			},
			wantLvl: PhishingDanger, wantReas: []string{ReasonDynamicRegistration, ReasonNonLoopbackRedirect},
		},
		{
			name: "pre-registered write scope on non-loopback is danger",
			in: PhishingInput{
				RegistrationMethod: "pre_registered", Resource: "mcp", Scope: "file_read file_write",
				RedirectHost: "https://app.example/cb", ClientName: "Office App",
			},
			wantLvl: PhishingDanger, wantReas: []string{ReasonWriteScope, ReasonNonLoopbackRedirect},
		},
		{
			name: "aud=console alone is danger (high privilege)",
			in: PhishingInput{
				RegistrationMethod: "pre_registered", Resource: "console", Scope: "console.read",
				RedirectHost: "http://127.0.0.1:3000", ClientName: "Office App", IsTrustedConsole: true,
			},
			wantLvl: PhishingDanger, wantReas: []string{ReasonHighPrivilege},
		},
		{
			name: "name similar to trusted client is danger",
			in: PhishingInput{
				RegistrationMethod: "pre_registered", Resource: "mcp", Scope: "file_read",
				RedirectHost: "http://127.0.0.1:3000", ClientName: "console-wab",
			},
			wantLvl: PhishingDanger, wantReas: []string{ReasonSimilarToTrusted},
		},
		{
			name: "impersonation via suzumemcp keyword is danger",
			in: PhishingInput{
				RegistrationMethod: "pre_registered", Resource: "mcp", Scope: "file_read",
				RedirectHost: "http://127.0.0.1:3000", ClientName: "SuzumeMCP Console",
			},
			wantLvl: PhishingDanger, wantReas: []string{ReasonSimilarToTrusted},
		},
		{
			name: "write scope alone on loopback is caution",
			in: PhishingInput{
				RegistrationMethod: "pre_registered", Resource: "mcp", Scope: "command_run",
				RedirectHost: "http://127.0.0.1:3000", ClientName: "Office App",
			},
			wantLvl: PhishingCaution, wantReas: []string{ReasonWriteScope},
		},
		{
			name: "non-loopback redirect alone is caution",
			in: PhishingInput{
				RegistrationMethod: "pre_registered", Resource: "mcp", Scope: "file_read",
				RedirectHost: "https://app.example/cb", ClientName: "Office App",
			},
			wantLvl: PhishingCaution, wantReas: []string{ReasonNonLoopbackRedirect},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluatePhishing(tc.in)
			if got.Level != tc.wantLvl {
				t.Fatalf("level = %q, want %q (reasons %v)", got.Level, tc.wantLvl, got.Reasons)
			}
			if got.MessageJA == "" {
				t.Fatalf("message_ja is empty")
			}
			if len(got.Reasons) != len(tc.wantReas) {
				t.Fatalf("reasons = %v, want %v", got.Reasons, tc.wantReas)
			}
			for i, want := range tc.wantReas {
				if got.Reasons[i] != want {
					t.Fatalf("reasons = %v, want %v", got.Reasons, tc.wantReas)
				}
			}
		})
	}
}

func TestIsWriteScopeToken(t *testing.T) {
	write := []string{"file_write", "command_run", "window_input", "fs.write", "file_delete", "files.force_delete", "settings.write", "grants.write", "nodes.revoke", "manifest.approve"}
	for _, s := range write {
		if !isWriteScopeToken(s) {
			t.Errorf("%q should be classified as a write/execute/destroy scope", s)
		}
	}
	read := []string{"file_read", "read", "mcp:read", "openid", "profile", "console.read", "file_stat"}
	for _, s := range read {
		if isWriteScopeToken(s) {
			t.Errorf("%q should not be classified as a write scope", s)
		}
	}
}
