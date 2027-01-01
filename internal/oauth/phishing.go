package oauth

import (
	"net/url"
	"strings"
)

// Phishing warning levels (oauth_authorize_requests.phishing_level CHECK).
const (
	PhishingNone    = "none"
	PhishingCaution = "caution"
	PhishingDanger  = "danger"
)

// Phishing reason identifiers returned in PhishingWarning.Reasons.
const (
	ReasonDynamicRegistration = "dynamic_registration"
	ReasonHighPrivilege       = "high_privilege_resource"
	ReasonWriteScope          = "write_scope"
	ReasonNonLoopbackRedirect = "non_loopback_redirect"
	ReasonSimilarToTrusted    = "similar_to_trusted_client"
)

// PhishingWarning is the phishing_warning object of the lookup / DCR pending
// responses: level none|caution|danger, machine-readable reason identifiers
// and a Japanese message for the Console confirmation screen.
type PhishingWarning struct {
	Level     string   `json:"level"`
	Reasons   []string `json:"reasons"`
	MessageJA string   `json:"message_ja"`
}

// PhishingInput is everything the warning evaluation looks at.
type PhishingInput struct {
	RegistrationMethod string
	Resource           string // audience: mcp|api|board|console
	Scope              string
	RedirectHost       string // scheme://host[:port]
	ClientName         string
	IsTrustedConsole   bool
}

// trustedClientNames are the names of the first-party console clients the
// Console UI knows about. A dynamically registered client (or a pre-registered
// one that is not a trusted console client) whose name is similar to one of
// them is treated as a phishing / impersonation risk.
var trustedClientNames = []string{
	"console-web",
	"console-android",
	"console-cli",
	"console-desktop",
	"suzumemcp console web",
	"suzumemcp console android",
	"suzumemcp console cli",
	"suzumemcp console",
	"console",
}

// writeScopeKeywords classify a scope token as a write / execute / destroy
// scope. Read-only tokens (file_read, read, mcp:read, openid, profile, ...) do
// not match.
var writeScopeKeywords = []string{
	"write", "delete", "remove", "command", "exec", "run", "input", "edit",
	"move", "copy", "mkdir", "restore", "upload", "share_create", "manage",
	"approve", "revoke", "wake", "admin", "control", "settings", "guardrails",
	"features", "aliases", "force_delete", "kill", "stop",
}

func isWriteScopeToken(tok string) bool {
	t := strings.ToLower(strings.TrimSpace(tok))
	if t == "" {
		return false
	}
	for _, kw := range writeScopeKeywords {
		if strings.Contains(t, kw) {
			return true
		}
	}
	return false
}

// hasWriteScope reports whether any scope token is a write/execute/destroy scope.
func hasWriteScope(scope string) bool {
	for _, tok := range strings.Fields(scope) {
		if isWriteScopeToken(tok) {
			return true
		}
	}
	return false
}

// isLoopbackRedirectHost reports whether redirectHost (scheme://host[:port])
// points at the local machine (localhost, 127.0.0.1, [::1]).
func isLoopbackRedirectHost(redirectHost string) bool {
	host := strings.TrimSpace(redirectHost)
	if host == "" {
		return false
	}
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		return isLoopbackHost(u.Hostname())
	}
	return false
}

// similarToTrustedClientName reports whether name looks like one of the
// first-party trusted console client names (exact case-insensitive match,
// small edit distance, or a console/suzume keyword).
func similarToTrustedClientName(name string) bool {
	n := strings.ToLower(strings.Join(strings.Fields(name), " "))
	if n == "" {
		return false
	}
	for _, trusted := range trustedClientNames {
		t := strings.ToLower(trusted)
		if n == t {
			return true
		}
		if len(n) <= 48 && len(t) <= 48 && levenshtein(n, t) <= 2 {
			return true
		}
	}
	if strings.Contains(n, "console") || strings.Contains(n, "suzumecp") || strings.Contains(n, "suzumemcp") {
		return true
	}
	return false
}

func levenshtein(a, b string) int {
	ar, br := []rune(a), []rune(b)
	if len(ar) == 0 {
		return len(br)
	}
	prev := make([]int, len(br)+1)
	cur := make([]int, len(br)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ar); i++ {
		cur[0] = i
		for j := 1; j <= len(br); j++ {
			cost := 1
			if ar[i-1] == br[j-1] {
				cost = 0
			}
			cur[j] = min3(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(br)]
}

func min3(a, b, c int) int {
	if b < a {
		a = b
	}
	if c < a {
		a = c
	}
	return a
}

// EvaluatePhishing computes the phishing_warning of an authorization request
// or a pending DCR client.
//
// Rules (docs/suzumemcp-spec-oauth-and-files.md §1):
//
//	① registration_method is dcr or cimd          → caution factor
//	② resource is high privilege (aud=console)     → danger factor
//	③ scope contains a write/execute/destroy scope → caution factor
//	④ redirect_host is not loopback                → caution factor
//	⑤ client_name resembles a trusted client name  → danger factor
//
// Two or more caution factors, or any danger factor, produce "danger"; one
// caution factor produces "caution"; none produces "none".
func EvaluatePhishing(in PhishingInput) PhishingWarning {
	reasons := []string{}
	low := 0
	high := false

	reg := strings.ToLower(strings.TrimSpace(in.RegistrationMethod))
	if reg == "dcr" || reg == "cimd" {
		reasons = append(reasons, ReasonDynamicRegistration)
		low++
	}
	if strings.EqualFold(strings.TrimSpace(in.Resource), AudienceConsole) {
		reasons = append(reasons, ReasonHighPrivilege)
		high = true
	}
	if hasWriteScope(in.Scope) {
		reasons = append(reasons, ReasonWriteScope)
		low++
	}
	if !isLoopbackRedirectHost(in.RedirectHost) {
		reasons = append(reasons, ReasonNonLoopbackRedirect)
		low++
	}
	trustedPreRegistered := reg == "pre_registered" && in.IsTrustedConsole
	if !trustedPreRegistered && similarToTrustedClientName(in.ClientName) {
		reasons = append(reasons, ReasonSimilarToTrusted)
		high = true
	}

	level := PhishingNone
	switch {
	case high || low >= 2:
		level = PhishingDanger
	case low == 1:
		level = PhishingCaution
	}
	return PhishingWarning{
		Level:     level,
		Reasons:   reasons,
		MessageJA: phishingMessageJA(level, reasons),
	}
}

func phishingMessageJA(level string, reasons []string) string {
	switch level {
	case PhishingDanger:
		msg := "危険な承認リクエストの可能性があります。リダイレクト先ホストと要求元クライアントを確認し、心当たりがなければ拒否してください。"
		if containsReason(reasons, ReasonHighPrivilege) {
			msg = "管理者権限（console）を要求しています。心当たりがない限り承認しないでください。"
		} else if containsReason(reasons, ReasonSimilarToTrusted) {
			msg = "正規のクライアント名に似せた名前のクライアントです。なりすましの可能性があります。"
		}
		return msg
	case PhishingCaution:
		return "注意が必要な承認リクエストです。クライアント名とリダイレクト先を確認してから決裁してください。"
	default:
		return "フィッシングの兆候は検出されませんでした。内容を確認して決裁してください。"
	}
}

func containsReason(reasons []string, want string) bool {
	for _, r := range reasons {
		if r == want {
			return true
		}
	}
	return false
}
