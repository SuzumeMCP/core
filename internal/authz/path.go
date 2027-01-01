package authz

import (
	"strings"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/errors"
)

// Path modes of the unified POSIX / native path contract (SNP §7, spec-oauth-and-files).
const (
	PathModePOSIX  = "posix"
	PathModeNative = "native"
)

// Path styles of manifest mounts.
const (
	PathStyleWindows     = "windows"
	PathStylePOSIX       = "posix"
	PathStyleVirtualRoot = "virtual_root"
)

// NormalizePath validates and normalizes raw for the requested path mode.
//
//   - path_mode "" or "posix": raw must be an absolute POSIX path; "." and ".."
//     segments are resolved lexically (a ".." above the root is SV_FIL101), and
//     the result is path.Clean-like (/a//b -> /a/b, trailing "/" removed).
//   - path_mode "native": the path is a native path expression. For
//     path_style "windows" backslashes become "/", a "\\?\" prefix is removed
//     and duplicate separators collapse; "." and ".." are resolved lexically
//     without requiring an absolute path. Relative native paths are rejected
//     (the Node rejects ambiguous relative paths with OPS701 as well).
//   - any other path_mode value is SV_FIL102 INVALID_PATH_MODE.
//
// Case folding is driven by caseSensitive: only a case-insensitive mount
// (caseSensitive == false) folds the path to lower case. A case-sensitive
// path keeps its exact case — there is no unconditional ToLower.
func NormalizePath(raw, mode string, caseSensitive bool, pathStyle string) (string, *errors.Error) {
	if mode == "" {
		mode = PathModePOSIX
	}
	if mode != PathModePOSIX && mode != PathModeNative {
		return "", errors.New("SV_FIL102").WithDetail("path_mode must be posix or native")
	}
	if raw == "" {
		return "", errors.New("SV_FIL101").WithDetail("path is empty")
	}
	if len(raw) > 4096 {
		return "", errors.New("SV_FIL101").WithDetail("path is too long")
	}
	if !utf8.ValidString(raw) {
		return "", errors.New("SV_FIL101").WithDetail("path is not valid UTF-8")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == 0 || c < 0x20 || c == 0x7f {
			return "", errors.New("SV_FIL101").WithDetail("path contains a NUL or control character")
		}
	}
	var out string
	if mode == PathModePOSIX {
		if !strings.HasPrefix(raw, "/") {
			return "", errors.New("SV_FIL101").WithDetail("posix path must be absolute")
		}
		clean, ok := cleanSegments(strings.Split(raw, "/"), true)
		if !ok {
			return "", errors.New("SV_FIL101").WithDetail("path escapes the root")
		}
		out = "/" + strings.Join(clean, "/")
	} else {
		p := raw
		if pathStyle == PathStyleWindows || hasDriveLetter(p) {
			if len(p) >= 4 && (strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`)) {
				return "", errors.New("SV_FIL101").WithDetail("device namespace paths are rejected")
			}
			p = strings.ReplaceAll(p, `\`, "/")
		}
		drive := ""
		if hasDriveLetter(p) {
			drive = strings.ToUpper(p[:1]) + ":"
			p = p[2:]
		}
		if !strings.HasPrefix(p, "/") && drive == "" {
			return "", errors.New("SV_FIL101").WithDetail("native path must be absolute")
		}
		clean, ok := cleanSegments(strings.Split(p, "/"), drive != "")
		if !ok {
			return "", errors.New("SV_FIL101").WithDetail("path escapes its root")
		}
		if drive != "" {
			out = drive + "/" + strings.Join(clean, "/")
		} else {
			out = "/" + strings.Join(clean, "/")
		}
	}
	if !caseSensitive {
		out = strings.ToLower(out)
	}
	return out, nil
}

func hasDriveLetter(p string) bool {
	if len(p) < 2 || p[1] != ':' {
		return false
	}
	c := p[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// cleanSegments resolves "." and ".." lexically. A ".." that would leave the
// root is rejected (ok == false); with rooted == false leading ".." is also
// rejected because a relative native path has already been refused.
func cleanSegments(segs []string, rooted bool) ([]string, bool) {
	out := make([]string, 0, len(segs))
	for _, s := range segs {
		switch s {
		case "", ".":
			continue
		case "..":
			if len(out) == 0 {
				if rooted {
					return nil, false
				}
				return nil, false
			}
			out = out[:len(out)-1]
		default:
			out = append(out, s)
		}
	}
	return out, true
}

// MatchPath reports whether the deny-path pattern denies path.
//
// Both are matched segment-wise after the same normalization:
//
//   - "**" matches any number of segments (including none);
//   - "*" matches any run of characters inside one segment;
//   - "?" matches one character inside one segment;
//   - a literal pattern matches the path itself and every descendant of the
//     path (a deny rule for /etc also denies /etc/passwd).
//
// caseSensitive drives folding of both the pattern and the path.
func MatchPath(pattern, path string, caseSensitive bool) bool {
	if pattern == "" {
		return false
	}
	pat := strings.ReplaceAll(pattern, `\`, "/")
	if !caseSensitive {
		pat = strings.ToLower(pat)
		path = strings.ToLower(path)
	}
	patSegs := splitNonEmpty(pat)
	pathSegs := splitNonEmpty(path)
	if len(patSegs) == 0 {
		// A rule for the root ("/") or a bare "**" matches every path.
		t := strings.TrimSpace(pat)
		return t == "/" || t == "**" || t == "/*"
	}
	// Match the pattern against a prefix of the path: the pattern must consume
	// 1..len(pathSegs) segments entirely (descendants of a matched path are
	// denied too).
	return matchSegs(patSegs, pathSegs)
}

func splitNonEmpty(p string) []string {
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		if s == "" {
			continue
		}
		out = append(out, s)
	}
	return out
}

// matchSegs reports whether pattern segments match a non-empty prefix of path
// segments (the whole pattern consumed while path may continue).
func matchSegs(pat, path []string) bool {
	if len(pat) == 0 {
		// The pattern was fully consumed: it matched the prefix so far. The
		// prefix must be non-empty (a deny rule is never the root itself unless
		// its pattern is "/").
		return true
	}
	if pat[0] == "**" {
		// "**" consumes zero or more segments.
		for i := 0; i <= len(path); i++ {
			if matchSegs(pat[1:], path[i:]) {
				return true
			}
		}
		return false
	}
	if len(path) == 0 {
		return false
	}
	if !matchSegment(pat[0], path[0]) {
		return false
	}
	// Try to continue; if the pattern ends here, the prefix matched.
	return matchSegs(pat[1:], path[1:])
}

// matchSegment matches one pattern segment against one path segment: "*" is
// any run of characters and "?" one character. Both are already case-folded
// when needed.
func matchSegment(pat, s string) bool {
	return globMatch(pat, s)
}

// globMatch is a linear wildcard matcher where '*' matches any run of
// characters (including none) and '?' matches exactly one character.
func globMatch(pat, s string) bool {
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(pat) && (pat[pi] == '?' || pat[pi] == s[si]):
			pi++
			si++
		case pi < len(pat) && pat[pi] == '*':
			star = pi
			mark = si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(pat) && pat[pi] == '*' {
		pi++
	}
	return pi == len(pat)
}

// MatchString matches a non-path subject (operation name, command line) by
// the same wildcard rules: '*' any run, '?' one character.
func MatchString(pattern, s string) bool {
	if pattern == "" {
		return s == ""
	}
	return globMatch(pattern, s)
}
