package errors

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// Profile identifies a SuzumeMCP profile for OAuth protected-resource metadata
// (RFC 9728). The Bearer-protected profiles are mcp, api and board; console is
// listed for completeness but has no OAuth protected-resource document.
type Profile string

const (
	ProfileMCP     Profile = "mcp"
	ProfileConsole Profile = "console"
	ProfileAPI     Profile = "api"
	ProfileBoard   Profile = "board"
)

const protectedResourcePrefix = "/.well-known/oauth-protected-resource/"

// ChallengeKind selects one of the three RFC 6750 Bearer WWW-Authenticate
// patterns required by the SuzumeMCP error specification.
type ChallengeKind int

const (
	// ChallengeMissingToken is the 401 challenge when no token was presented:
	//   Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>"
	// (no error parameter).
	ChallengeMissingToken ChallengeKind = iota
	// ChallengeInvalidToken is the 401 challenge for an invalid, malformed or
	// expired token (SV_OAU202 and the malformed case of SV_OAU201):
	//   Bearer error="invalid_token", resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>"
	ChallengeInvalidToken
	// ChallengeInsufficientScope is the 403 challenge when the token lacks a
	// required scope (SV_AUT201):
	//   Bearer error="insufficient_scope", scope="...", resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>"
	ChallengeInsufficientScope
)

// validResourceProfile reports whether profile has an OAuth protected-resource
// metadata document (mcp, api, board).
func validResourceProfile(profile Profile) bool {
	switch profile {
	case ProfileMCP, ProfileAPI, ProfileBoard:
		return true
	}
	return false
}

// validHost accepts host[:port] (DNS name, IPv4 or bracketed IPv6). It rejects
// empty strings, whitespace, quotes, slashes, userinfo and other characters
// that could break out of the resource_metadata quoted-string.
func validHost(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == ':', c == '[', c == ']':
		default:
			return false
		}
	}
	return true
}

// validScope checks the RFC 6749 scope grammar: one or more scope-tokens
// separated by single spaces. The grammar excludes `"`, `\` and control
// characters, so the value can be quoted without escaping.
func validScope(scope string) bool {
	if scope == "" || strings.HasPrefix(scope, " ") || strings.HasSuffix(scope, " ") || strings.Contains(scope, "  ") {
		return false
	}
	for i := 0; i < len(scope); i++ {
		c := scope[i]
		if c == ' ' {
			continue
		}
		if c == 0x21 || (c >= 0x23 && c <= 0x5B) || (c >= 0x5D && c <= 0x7E) {
			continue
		}
		return false
	}
	return true
}

// ResourceMetadataURL returns
// "https://<host>/.well-known/oauth-protected-resource/<profile>".
// It fails for an unsupported profile or a malformed host.
func ResourceMetadataURL(host string, profile Profile) (string, error) {
	if !validHost(host) {
		return "", fmt.Errorf("errors: invalid host %q for resource_metadata", host)
	}
	if !validResourceProfile(profile) {
		return "", fmt.Errorf("errors: profile %q has no oauth-protected-resource metadata", string(profile))
	}
	return "https://" + host + protectedResourcePrefix + string(profile), nil
}

// WWWAuthenticateMissingToken returns the 401 challenge without an error
// parameter for a request that carried no token. resource_metadata is always
// present.
func WWWAuthenticateMissingToken(host string, profile Profile) (string, error) {
	return WWWAuthenticate(ChallengeMissingToken, host, profile, "")
}

// WWWAuthenticateInvalidToken returns the 401 challenge with
// error="invalid_token" for an invalid, malformed or expired token.
// resource_metadata is always present.
func WWWAuthenticateInvalidToken(host string, profile Profile) (string, error) {
	return WWWAuthenticate(ChallengeInvalidToken, host, profile, "")
}

// WWWAuthenticateInsufficientScope returns the 403 challenge with
// error="insufficient_scope" and scope="..." for a token that lacks a required
// scope. resource_metadata is always present.
func WWWAuthenticateInsufficientScope(host string, profile Profile, scope string) (string, error) {
	if !validScope(scope) {
		return "", fmt.Errorf("errors: invalid scope %q for insufficient_scope challenge", scope)
	}
	return WWWAuthenticate(ChallengeInsufficientScope, host, profile, scope)
}

// WWWAuthenticate builds the RFC 6750 Bearer challenge for kind. Every kind
// includes resource_metadata="https://<host>/.well-known/oauth-protected-resource/<profile>".
func WWWAuthenticate(kind ChallengeKind, host string, profile Profile, scope string) (string, error) {
	meta, err := ResourceMetadataURL(host, profile)
	if err != nil {
		return "", err
	}
	quotedMeta := `resource_metadata="` + meta + `"`
	switch kind {
	case ChallengeMissingToken:
		return "Bearer " + quotedMeta, nil
	case ChallengeInvalidToken:
		return `Bearer error="invalid_token", ` + quotedMeta, nil
	case ChallengeInsufficientScope:
		if !validScope(scope) {
			return "", fmt.Errorf("errors: invalid scope %q for insufficient_scope challenge", scope)
		}
		return `Bearer error="insufficient_scope", scope="` + scope + `", ` + quotedMeta, nil
	default:
		return "", fmt.Errorf("errors: unknown WWW-Authenticate challenge kind %d", int(kind))
	}
}

// WriteHTTP writes e as a JSON HTTP error response with its catalog HTTP
// status and `Content-Type: application/json; charset=utf-8`.
//
// A nil e is answered with SV_SYS902 INTERNAL_ERROR (HTTP 500); an out-of-range
// status also falls back to 500.
func WriteHTTP(w http.ResponseWriter, e *Error) {
	if w == nil {
		return
	}
	if e == nil {
		e = New("SV_SYS902")
	}
	status := e.HTTPStatus
	if status < 100 || status > 599 {
		status = http.StatusInternalServerError
	}
	body, err := json.Marshal(e)
	if err != nil {
		// *Error contains only strings, ints and bools, so this cannot happen;
		// keep a minimal fallback instead of panicking.
		http.Error(w, `{"code":"SV_SYS902","name":"INTERNAL_ERROR"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

// WriteBearerError sets the RFC 6750 WWW-Authenticate challenge for kind and
// writes e as the JSON HTTP error response of WriteHTTP. The challenge is
// validated before anything is written.
//
// The error's HTTP status must match the challenge: 401 for missing/invalid
// token, 403 for insufficient_scope.
func WriteBearerError(w http.ResponseWriter, e *Error, host string, profile Profile, kind ChallengeKind, scope string) error {
	if w == nil {
		return fmt.Errorf("errors: nil http.ResponseWriter")
	}
	if e == nil {
		return fmt.Errorf("errors: nil error for bearer response")
	}
	wantStatus := http.StatusUnauthorized
	if kind == ChallengeInsufficientScope {
		wantStatus = http.StatusForbidden
	} else if kind != ChallengeMissingToken && kind != ChallengeInvalidToken {
		return fmt.Errorf("errors: unknown WWW-Authenticate challenge kind %d", int(kind))
	}
	if e.HTTPStatus != wantStatus {
		return fmt.Errorf("errors: %s has http_status %d, challenge kind requires %d", e.Code, e.HTTPStatus, wantStatus)
	}
	challenge, err := WWWAuthenticate(kind, host, profile, scope)
	if err != nil {
		return err
	}
	w.Header().Set("WWW-Authenticate", challenge)
	WriteHTTP(w, e)
	return nil
}
