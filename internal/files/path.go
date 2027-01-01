package files

import (
	"context"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// PathInput carries the path contract inputs of ValidatePath.
type PathInput struct {
	// Mode is "posix" (default when empty) or "native".
	Mode string
	// CaseSensitive drives case folding: only a case-insensitive mount folds
	// the path to lower case.
	CaseSensitive bool
	// PathStyle is windows | posix | virtual_root for native paths.
	PathStyle string
	// NodeID is required when Mode is "native" (SV_FIL102 when missing).
	NodeID string
}

// ResolvePathMode applies the path_mode switch order 設定 → クライアント
// プロファイル → 引数 (explicit argument wins). An empty result means posix.
func ResolvePathMode(settingMode, profileMode, argMode string) string {
	for _, m := range []string{argMode, profileMode, settingMode} {
		if strings.TrimSpace(m) != "" {
			return strings.ToLower(strings.TrimSpace(m))
		}
	}
	return authz.PathModePOSIX
}

// reservedDeviceNames are the Windows reserved device base names rejected
// fail-closed (case-insensitive, with or without an extension).
var reservedDeviceNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// ValidatePath performs the fail-closed syntax checks (SV_FIL101) and the
// path_mode rules (SV_FIL102) and returns the normalized virtual path.
//
// Rejected with SV_FIL101:
//   - empty, over-long, invalid UTF-8, NUL / control characters;
//   - ".." segments before and after URL decoding, malformed percent escapes,
//     and double-encoded traversal (%2e%2e, %2f, %5c at any decode layer);
//   - "\\\\.\\" device namespace;
//   - Windows paths without a drive letter (\foo\bar), drive-relative paths
//     (C:foo\bar);
//   - Windows ADS (any ':' outside a leading drive letter);
//   - reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9);
//   - trailing dot or trailing space in any segment.
//
// path_mode "native" requires NodeID (SV_FIL102).
func ValidatePath(raw string, in PathInput) (string, *errors.Error) {
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = authz.PathModePOSIX
	}
	if mode != authz.PathModePOSIX && mode != authz.PathModeNative {
		return "", errCode("SV_FIL102", "path_mode must be posix or native")
	}
	if mode == authz.PathModeNative && strings.TrimSpace(in.NodeID) == "" {
		return "", errCode("SV_FIL102", "path_mode native requires node_id")
	}
	if err := checkRawPath(raw); err != nil {
		return "", err
	}
	if mode == authz.PathModePOSIX && strings.Contains(raw, `\`) {
		return "", errCode("SV_FIL101", "backslash is not allowed in a posix path")
	}
	if mode == authz.PathModeNative {
		if err := checkNativeSyntax(raw, in.PathStyle); err != nil {
			return "", err
		}
	} else if hasDriveLetter(raw) || strings.Contains(raw, ":") {
		return "", errCode("SV_FIL101", "drive letters and ADS are not allowed in a posix path")
	}
	norm, e := authz.NormalizePath(raw, mode, in.CaseSensitive, in.PathStyle)
	if e != nil {
		return "", e
	}
	if !strings.HasPrefix(norm, "/") && !hasDriveLetter(norm) {
		return "", errCode("SV_FIL101", "path is not absolute")
	}
	return norm, nil
}

// checkRawPath applies the syntax checks that hold for every path_mode.
func checkRawPath(raw string) *errors.Error {
	if raw == "" {
		return errCode("SV_FIL101", "path is empty")
	}
	if len(raw) > maxPathBytes {
		return errCode("SV_FIL101", "path is too long")
	}
	if !utf8.ValidString(raw) {
		return errCode("SV_FIL101", "path is not valid UTF-8")
	}
	for _, r := range raw {
		if r == 0 || r < 0x20 || r == 0x7f {
			return errCode("SV_FIL101", "path contains a NUL or control character")
		}
	}
	// Device namespace prefix "\\\\.\\" is always rejected.
	if strings.HasPrefix(raw, `\\.\`) || strings.HasPrefix(raw, `//./`) {
		return errCode("SV_FIL101", "device namespace paths are rejected")
	}
	// Percent-encoding: decode up to four layers. Any layer that yields a
	// dangerous sequence (.. segment, %2f, %5c, %2e%2e, NUL/control) or a
	// malformed escape rejects the path fail-closed.
	if err := checkEncodedTraversal(raw); err != nil {
		return err
	}
	// ".." segments in the raw path are rejected outright (before cleaning).
	if hasDotDotSegment(raw) {
		return errCode("SV_FIL101", "path contains a '..' segment")
	}
	if hasDotDotSegment(decodeDeep(raw)) {
		return errCode("SV_FIL101", "decoded path contains a '..' segment")
	}
	// ADS: any ':' that is not a leading drive letter is rejected.
	for i := 0; i < len(raw); i++ {
		if raw[i] != ':' {
			continue
		}
		if i == 1 && hasDriveLetter(raw) {
			continue
		}
		return errCode("SV_FIL101", "Windows alternate data stream paths are rejected")
	}
	// Per-segment Windows checks: reserved device names and trailing dot or
	// space. Segments are split on both separators.
	for _, seg := range splitPathSegments(raw) {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return errCode("SV_FIL101", "path segment has a trailing dot or space")
		}
		base := seg
		if dot := strings.IndexByte(base, '.'); dot >= 0 {
			base = base[:dot]
		}
		if reservedDeviceNames[strings.ToUpper(strings.TrimRight(base, " "))] {
			return errCode("SV_FIL101", "path uses a reserved device name")
		}
	}
	return nil
}

// checkEncodedTraversal walks up to four percent-decoding layers and rejects
// traversal revealing escapes, malformed escapes and control characters.
func checkEncodedTraversal(raw string) *errors.Error {
	cur := raw
	for layer := 0; layer < 4; layer++ {
		if !strings.Contains(cur, "%") {
			return nil
		}
		lowerCur := strings.ToLower(cur)
		if strings.Contains(lowerCur, "%2e%2e") || strings.Contains(lowerCur, "%2f") || strings.Contains(lowerCur, "%5c") {
			return errCode("SV_FIL101", "path contains URL-encoded traversal or separators")
		}
		dec, err := url.PathUnescape(cur)
		if err != nil {
			return errCode("SV_FIL101", "path contains a malformed percent escape")
		}
		lower := strings.ToLower(dec)
		if strings.Contains(lower, "%2e%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
			return errCode("SV_FIL101", "path contains double URL-encoded traversal")
		}
		for _, r := range dec {
			if r == 0 || r < 0x20 || r == 0x7f {
				return errCode("SV_FIL101", "encoded path contains a NUL or control character")
			}
		}
		if hasDotDotSegment(dec) {
			return errCode("SV_FIL101", "encoded path contains a '..' segment")
		}
		if dec == cur {
			return nil
		}
		cur = dec
	}
	return nil
}

func decodeDeep(raw string) string {
	cur := raw
	for i := 0; i < 4 && strings.Contains(cur, "%"); i++ {
		dec, err := url.PathUnescape(cur)
		if err != nil || dec == cur {
			return cur
		}
		cur = dec
	}
	return cur
}

func hasDotDotSegment(p string) bool {
	for _, seg := range splitPathSegments(p) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func splitPathSegments(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' })
}

func hasDriveLetter(p string) bool {
	if len(p) < 2 || p[1] != ':' {
		return false
	}
	c := p[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// checkNativeSyntax rejects ambiguous, drive-relative and device paths for
// path_mode "native".
func checkNativeSyntax(raw, pathStyle string) *errors.Error {
	// "\\\\?\\" long-path prefix is allowed and normalized by authz; "\\.\"
	// was already rejected.
	p := raw
	if strings.HasPrefix(p, `\\?\`) {
		p = p[4:]
	}
	if hasDriveLetter(p) {
		// Drive letter must be followed by a separator: C:foo is drive-relative.
		if len(p) < 3 || (p[2] != '\\' && p[2] != '/') {
			return errCode("SV_FIL101", "drive-relative paths are rejected")
		}
		return nil
	}
	if strings.HasPrefix(p, `\\`) {
		// UNC paths are ambiguous without a declared mount match; posix-style
		// /unc/... virtual paths are used instead.
		return errCode("SV_FIL101", "UNC paths are rejected")
	}
	if strings.HasPrefix(p, `\`) {
		return errCode("SV_FIL101", "Windows path without a drive letter is rejected")
	}
	if strings.Contains(p, `\`) {
		// Mixed separators without a drive letter are ambiguous.
		return errCode("SV_FIL101", "Windows path without a drive letter is rejected")
	}
	if !strings.HasPrefix(p, "/") {
		return errCode("SV_FIL101", "native path must be absolute")
	}
	_ = pathStyle
	return nil
}

// ---------------------------------------------------------------- mounts

// MountResolution is the declared node_mounts entry that covers a path under
// /nodes/<node_id>/...
type MountResolution struct {
	NodeID        string
	Mount         store.NodeMount
	RelPath       string
	AbsPath       string
	CaseSensitive bool
	ReadOnly      bool
}

// ResolveMount matches a normalized path of the form
// /nodes/<node_id>/<mount>/<rest> against the node's declared mounts
// (longest mount prefix wins).
func (s *Service) ResolveMount(ctx context.Context, normPath string) (MountResolution, *errors.Error) {
	if !strings.HasPrefix(normPath, "/nodes/") {
		return MountResolution{}, errCode("SV_FIL101", "path is not under /nodes/<node_id>")
	}
	rest := strings.TrimPrefix(normPath, "/nodes/")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return MountResolution{}, errCode("SV_FIL101", "path does not name a node and mount")
	}
	nodeID := rest[:slash]
	afterNode := rest[slash:] // "/<mount>/..."
	mounts, err := s.st.NodeMountsList(ctx, nodeID)
	if err != nil {
		return MountResolution{}, internalErr("files: load node mounts failed")
	}
	var best *store.NodeMount
	bestLen := -1
	for i := range mounts {
		m := mounts[i]
		mnt := strings.TrimRight(strings.TrimSpace(m.Mount), "/")
		if mnt == "" || mnt == "/" {
			mnt = ""
		}
		cmpNode, cmpMnt := afterNode, mnt
		if !m.CaseSensitive {
			cmpNode, cmpMnt = strings.ToLower(afterNode), strings.ToLower(mnt)
		}
		if cmpMnt == "" {
			if bestLen < 0 {
				best = &mounts[i]
				bestLen = 0
			}
			continue
		}
		if cmpNode == cmpMnt || strings.HasPrefix(cmpNode, cmpMnt+"/") {
			if len(cmpMnt) > bestLen {
				best = &mounts[i]
				bestLen = len(cmpMnt)
			}
		}
	}
	if best == nil {
		return MountResolution{}, errCode("SV_FIL101", "path is not under a declared mount")
	}
	rel := afterNode
	mnt := strings.TrimRight(strings.TrimSpace(best.Mount), "/")
	if mnt != "" {
		if best.CaseSensitive {
			rel = strings.TrimPrefix(afterNode, mnt)
		} else {
			rel = afterNode[len(mnt):]
			rel = strings.ToLower(rel)
		}
	}
	if rel == "" {
		rel = "/"
	}
	return MountResolution{
		NodeID:        nodeID,
		Mount:         *best,
		RelPath:       rel,
		AbsPath:       normPath,
		CaseSensitive: best.CaseSensitive,
		ReadOnly:      best.Access == "ro",
	}, nil
}

// CheckMountWrite enforces the mount write rules: a ro mount rejects writes
// with NP_OPS715, and an if_match request on a mount whose supports_if_match
// is false is NP_OPS718.
func CheckMountWrite(res MountResolution, hasIfMatch bool) *errors.Error {
	if res.ReadOnly {
		return errCode("NP_OPS715", "mount is read-only")
	}
	if hasIfMatch && !res.Mount.SupportsIfMatch {
		return errCode("NP_OPS718", "if_match is not supported on this mount")
	}
	return nil
}

// CheckMountMime enforces the mount allowed_mime allow-list (node_mounts.
// allowed_mime, the SNP manifest mount's allowed_mime). A disallowed MIME type
// is SV_FIL104 MIME_NOT_ALLOWED. An empty allow-list allows every type; an
// allow-list that cannot be parsed fails closed.
func CheckMountMime(res MountResolution, mimeType string) *errors.Error {
	patterns, ok := ParseAllowedMime(res.Mount.AllowedMime)
	if !ok {
		return errCode("SV_FIL104", "MIME type is not allowed by the mount allowed_mime list")
	}
	if !MimeAllowed(patterns, mimeType) {
		return errCode("SV_FIL104", "MIME type is not allowed by the mount allowed_mime list")
	}
	return nil
}

// MatchIfMatch reports whether ifMatch matches the current ETag or version of
// a server file. Accepted forms: "W/\"<sha>\"" / "\"<sha>\"" / raw sha256 /
// "\"<version>\"" / version digits / "*" (any existing file).
func MatchIfMatch(ifMatch string, sha256 string, version int) bool {
	v := strings.TrimSpace(ifMatch)
	if v == "" {
		return true
	}
	if v == "*" {
		return true
	}
	v = strings.TrimPrefix(v, "W/")
	v = strings.Trim(v, "\"")
	if v == sha256 {
		return true
	}
	if v == itoa(version) {
		return true
	}
	return false
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
