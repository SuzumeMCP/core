package snp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"
)

// Official SNP v0.2.0 contract bundle embedded at build time.
//
// Source (read-only fetch from SuzumeMCP/suzume-node-protocol):
//
//	release tag   v0.2.0 (commit 1bd776f3fd56db08908775a3de2558512ad75e4e)
//	release assets (GitHub Releases v0.2.0):
//	  SPEC.md              sha256 ed8ebe1d6cefb3a144a9199d4a4afcecf276ce30d180dd8b49ebfd2b974f8822
//	  SPEC.ja.md           sha256 fd24da2d6a7d4db5d1009d69fcb5b77ab5e55796560170f7df2798c113510263
//	  protocol.json        sha256 c0d03f82edb7e3fa205066c9c13a7cd87b25e36b43f36f59d3e8553e638d2184
//	  operations.json      sha256 536e0da0420364eb5de1649d4938548d75eade1820d4e44d78bedccc34c900ba
//	  errors.json          sha256 668221dd1202784d2c03420ce0dd5a6ecd0466af3a369045a72e40b678d8c225
//	  LICENSE              sha256 cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30
//	  NOTICE               sha256 7dea206e015608dc172ab2c9c8b66cabc0c092101717b86466feef47deed62db
//	  PUBLIC_KEY_SHA256.txt sha256 b17f4eb27000b9176c335ec1b3d2e765d9c20df1092c3c5c51649dea668aba2b
//	  SHA256SUMS.txt       sha256 bd2ffc1455b17b6030e946b465bcd5253cbab92935ff531d906103d616dc199d
//	  SHA256SUMS.txt.sig   detached Ed25519 signature (64 bytes) over SHA256SUMS.txt
//	keys/Suzume-Node-Protocol.pub.pem (tag v0.2.0) sha256 f28b7330d1238dd16c29fae5c8c4ffab02dc41a3b3d4b2f49adca8dc466ec3b6
//
// SHA256SUMS.txt lists exactly the 9 files above; every line is verified
// against the embedded bytes during bundle verification.
//
//go:embed all:bundle
var bundleFilesFS embed.FS

// Bundle layout and SNP contract acceptance constants.
const (
	// ReleaseTag is the embedded SNP release.
	ReleaseTag = "v0.2.0"
	// ReleaseCommit is the SuzumeMCP/suzume-node-protocol commit of the tag.
	ReleaseCommit = "1bd776f3fd56db08908775a3de2558512ad75e4e"
	// EmbeddedReleaseKeyID is "sha256:" + sha256(exact PEM bytes) of the
	// pinned v0.2.0 release key (PUBLIC_KEY_SHA256.txt).
	EmbeddedReleaseKeyID = "sha256:f28b7330d1238dd16c29fae5c8c4ffab02dc41a3b3d4b2f49adca8dc466ec3b6"
	// ReleaseProtocolSHA256 is "sha256:" + sha256(protocol.json) of v0.2.0.
	ReleaseProtocolSHA256 = "sha256:c0d03f82edb7e3fa205066c9c13a7cd87b25e36b43f36f59d3e8553e638d2184"

	// AllowedMajor and MinAllowedMinor implement the SNP acceptance rule:
	// ProtocolMajor == 0 && ProtocolMinor >= 2 (0.1 rejected, 0.2/0.3 accepted).
	AllowedMajor     = 0
	MinAllowedMinor  = 2
	dirBundle        = "bundle/"
	fileProtocol     = "protocol.json"
	fileOperations   = "operations.json"
	fileErrors       = "errors.json"
	fileSpec         = "SPEC.md"
	fileSpecJA       = "SPEC.ja.md"
	fileLicense      = "LICENSE"
	fileNotice       = "NOTICE"
	filePublicKeySum = "PUBLIC_KEY_SHA256.txt"
	fileSHA256SUMS   = "SHA256SUMS.txt"
	fileSHA256SUMSig = "SHA256SUMS.txt.sig"
	filePinnedPEM    = "keys/Suzume-Node-Protocol.pub.pem"
	ed25519Alg       = "Ed25519"
	// KeyRoleActive marks the active release key; KeyRoleRecovery marks a
	// pre-pinned recovery/next key accepted for verification.
	KeyRoleActive   = "active"
	KeyRoleRecovery = "recovery"
)

// Bundle verification errors. They never carry key material or file bytes.
var (
	// ErrBundleSignature means the detached Ed25519 signature did not verify
	// with any non-revoked pinned key.
	ErrBundleSignature = errors.New("snp: bundle signature verification failed")
	// ErrBundleChecksum means SHA256SUMS.txt is malformed or a file is
	// missing or does not match its checksum line.
	ErrBundleChecksum = errors.New("snp: bundle checksum verification failed")
	// ErrBundleProtocol means protocol.json is malformed, not official or
	// not an accepted protocol version (major==0 && minor>=2).
	ErrBundleProtocol = errors.New("snp: bundle protocol is invalid or unsupported")
	// ErrBundleRevoked means the signing key is revoked.
	ErrBundleRevoked = errors.New("snp: bundle signing key is revoked")
)

// PinnedKey is one embedded/pinned SNP release verification key.
type PinnedKey struct {
	KeyID     string // "sha256:" + lowercase hex sha256(exact PEM bytes)
	Alg       string // "Ed25519"
	Role      string // active | recovery (recovery/next keys are pre-pinned)
	PublicKey ed25519.PublicKey
	PEM       []byte
}

// ParsePinnedKeyPEM parses an Ed25519 release public key PEM and derives its
// key id from the exact PEM bytes (the same value as PUBLIC_KEY_SHA256.txt).
func ParsePinnedKeyPEM(pemBytes []byte, role string) (PinnedKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" {
		return PinnedKey{}, fmt.Errorf("%w: pinned key is not a PUBLIC KEY PEM", ErrBundleProtocol)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return PinnedKey{}, fmt.Errorf("%w: pinned key cannot be parsed", ErrBundleProtocol)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return PinnedKey{}, fmt.Errorf("%w: pinned key is not Ed25519", ErrBundleProtocol)
	}
	if role == "" {
		role = KeyRoleActive
	}
	sum := sha256.Sum256(pemBytes)
	return PinnedKey{
		KeyID:     "sha256:" + hex.EncodeToString(sum[:]),
		Alg:       ed25519Alg,
		Role:      role,
		PublicKey: append(ed25519.PublicKey(nil), pub...),
		PEM:       append([]byte(nil), pemBytes...),
	}, nil
}

// EmbeddedPinnedKeys returns the pinned release key(s) compiled into the
// server: the v0.2.0 active key plus any pre-pinned recovery/next keys (none
// are published yet; callers may append extra PinnedKeys through
// VerifyOptions.PinnedKeys).
func EmbeddedPinnedKeys() []PinnedKey {
	data, err := bundleFilesFS.ReadFile(dirBundle + filePinnedPEM)
	if err != nil {
		return nil
	}
	key, err := ParsePinnedKeyPEM(data, KeyRoleActive)
	if err != nil || key.KeyID != EmbeddedReleaseKeyID {
		return nil
	}
	return []PinnedKey{key}
}

// BundleFiles is the raw material of a release bundle to be verified.
type BundleFiles struct {
	// Files maps bundle-relative names (e.g. "protocol.json",
	// "keys/Suzume-Node-Protocol.pub.pem") to their exact bytes.
	Files map[string][]byte
	// SHA256SUMS is the exact SHA256SUMS.txt bytes.
	SHA256SUMS []byte
	// SHA256SUMSsig is the detached Ed25519 signature over SHA256SUMS.txt.
	SHA256SUMSsig []byte
}

// DisabledEntry is one disabled[] kill-switch entry of protocol.json.
type DisabledEntry struct {
	Kind       string `json:"kind"`
	Target     string `json:"target"`
	Reason     string `json:"reason,omitempty"`
	AdvisoryID string `json:"advisory_id,omitempty"`
	Since      string `json:"since,omitempty"`
}

// Disabled kinds defined by SNP v0.2.0 §13.
const (
	DisabledOperation           = "operation"
	DisabledE2EESuite           = "e2ee_suite"
	DisabledSigAlg              = "sig_alg"
	DisabledTransport           = "transport"
	DisabledExperimentalFeature = "experimental_feature"
)

// Protocol is the verified subset of the SNP release protocol.json.
type Protocol struct {
	SchemaVersion      string            `json:"schema_version"`
	ProtocolMajor      int               `json:"protocol_major"`
	ProtocolMinor      int               `json:"protocol_minor"`
	SpecPatch          int               `json:"spec_patch"`
	ReleaseStatus      string            `json:"release_status"`
	SpecRelease        string            `json:"spec_release"`
	BasePathTemplate   string            `json:"base_path_template"`
	Transports         []string          `json:"transports"`
	SigAlgs            []string          `json:"sig_algs"`
	E2EESuites         []string          `json:"e2ee_suites"`
	DefaultLimits      map[string]int64  `json:"default_limits"`
	Disabled           []DisabledEntry   `json:"disabled"`
	SecurityAdvisories []json.RawMessage `json:"security_advisories"`
}

// Bundle is a fully verified SNP release bundle.
type Bundle struct {
	Protocol      Protocol
	ProtocolRaw   []byte
	OperationsRaw []byte
	ErrorsRaw     []byte
	Spec          []byte
	// BundleSHA256 is "sha256:" + hex(sha256(exact protocol.json bytes)).
	BundleSHA256 string
	// SignedByKeyID is the pinned key that verified the bundle signature.
	SignedByKeyID string
	VerifiedAt    time.Time
	Files         map[string][]byte
}

// VerifyOptions configures VerifyBundle / VerifyEmbedded.
type VerifyOptions struct {
	// PinnedKeys is the trust anchor list (active plus recovery/next keys).
	// nil means EmbeddedPinnedKeys().
	PinnedKeys []PinnedKey
	// RevokedKeyIDs lists key ids that must never verify a bundle, even when
	// they are still pinned (snp.revoked_key_ids / revoked_key_ids table).
	RevokedKeyIDs []string
	// Now is the verification timestamp (default time.Now UTC).
	Now time.Time
	// RequireOfficial rejects pre-release/draft bundles (default true; only
	// an explicit false is honored, which auto-sync rules never allow).
	AllowNonOfficial bool
}

// EmbeddedFiles reads the embedded v0.2.0 bundle into BundleFiles.
func EmbeddedFiles() (BundleFiles, error) {
	sums, err := bundleFilesFS.ReadFile(dirBundle + fileSHA256SUMS)
	if err != nil {
		return BundleFiles{}, fmt.Errorf("%w: embedded checksum list missing", ErrBundleChecksum)
	}
	sig, err := bundleFilesFS.ReadFile(dirBundle + fileSHA256SUMSig)
	if err != nil {
		return BundleFiles{}, fmt.Errorf("%w: embedded checksum signature missing", ErrBundleSignature)
	}
	bf := BundleFiles{Files: map[string][]byte{}, SHA256SUMS: sums, SHA256SUMSsig: sig}
	bundleRoot := strings.TrimSuffix(dirBundle, "/")
	entries, err := fs.ReadDir(bundleFilesFS, bundleRoot)
	if err != nil {
		return BundleFiles{}, fmt.Errorf("%w: embedded bundle unreadable", ErrBundleChecksum)
	}
	var walk func(dir, rel string) error
	walk = func(dir, rel string) error {
		ents, rerr := fs.ReadDir(bundleFilesFS, dir)
		if rerr != nil {
			return rerr
		}
		for _, ent := range ents {
			full := dir + "/" + ent.Name()
			name := ent.Name()
			if rel != "" {
				name = rel + "/" + name
			}
			if ent.IsDir() {
				if werr := walk(full, name); werr != nil {
					return werr
				}
				continue
			}
			if name == fileSHA256SUMS || name == fileSHA256SUMSig {
				continue
			}
			data, rerr := bundleFilesFS.ReadFile(full)
			if rerr != nil {
				return rerr
			}
			bf.Files[name] = data
		}
		return nil
	}
	if err := walk(bundleRoot, ""); err != nil {
		return BundleFiles{}, fmt.Errorf("%w: embedded bundle unreadable", ErrBundleChecksum)
	}
	if len(entries) == 0 {
		return BundleFiles{}, fmt.Errorf("%w: embedded bundle is empty", ErrBundleChecksum)
	}
	return bf, nil
}

// VerifyEmbedded verifies the embedded official v0.2.0 bundle. It is called
// at startup and on every reload; any error must be treated as fail-closed.
func VerifyEmbedded(opts VerifyOptions) (*Bundle, error) {
	bf, err := EmbeddedFiles()
	if err != nil {
		return nil, err
	}
	return VerifyBundle(bf, opts)
}

// ProtocolAllowed implements the SNP acceptance rule: major must be 0 and
// minor at least 2 (0.1 rejected; 0.2 and 0.3 accepted). Any other major is
// rejected: a new major is never auto-jumped to.
func ProtocolAllowed(major, minor int) bool {
	return major == AllowedMajor && minor >= MinAllowedMinor
}

// parseSHA256SUMS parses `SHA256SUMS.txt` lines ("<64 hex>  <name>") and
// returns name -> lowercase hex.
func parseSHA256SUMS(data []byte) (map[string]string, error) {
	out := map[string]string{}
	lines := bytes.Split(data, []byte("\n"))
	for _, raw := range lines {
		line := strings.TrimSpace(string(raw))
		if line == "" {
			continue
		}
		sp := strings.IndexAny(line, " \t")
		if sp != 64 {
			return nil, fmt.Errorf("%w: malformed SHA256SUMS.txt line", ErrBundleChecksum)
		}
		sum := strings.ToLower(line[:sp])
		if _, err := hex.DecodeString(sum); err != nil {
			return nil, fmt.Errorf("%w: SHA256SUMS.txt has a non-hex digest", ErrBundleChecksum)
		}
		name := strings.TrimSpace(line[sp:])
		name = strings.TrimPrefix(name, "*") // binary-mode marker
		if err := validateBundleFileName(name); err != nil {
			return nil, err
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("%w: duplicate SHA256SUMS.txt entry", ErrBundleChecksum)
		}
		out[name] = sum
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: SHA256SUMS.txt is empty", ErrBundleChecksum)
	}
	return out, nil
}

// validateBundleFileName accepts only clean relative bundle-relative names:
// no absolute path, no "./" prefix, no ".." segment and no backslash.
func validateBundleFileName(name string) error {
	if name == "" || len(name) > 256 || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "./") || strings.Contains(name, "\\") || strings.ContainsRune(name, 0) {
		return fmt.Errorf("%w: unsafe bundle file name", ErrBundleChecksum)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: unsafe bundle file name", ErrBundleChecksum)
		}
	}
	return nil
}

// VerifyBundle verifies a bundle in the mandatory SNP order:
//
//	(1) verify the detached Ed25519 signature over SHA256SUMS.txt with a
//	    pinned key that is NOT in revoked_key_ids[];
//	(2) verify every SHA256SUMS.txt line against the supplied file bytes;
//	(3) parse protocol.json and check release_status and the accepted
//	    protocol version (major==0 && minor>=2);
//	(4) apply disabled[] and reject revoked keys / malformed entries.
//
// Any failure returns an error wrapping ErrBundleSignature, ErrBundleChecksum,
// ErrBundleProtocol or ErrBundleRevoked: callers stay fail-closed.
func VerifyBundle(files BundleFiles, opts VerifyOptions) (*Bundle, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	pins := opts.PinnedKeys
	if pins == nil {
		pins = EmbeddedPinnedKeys()
	}
	if len(pins) == 0 {
		return nil, fmt.Errorf("%w: no pinned release key is available", ErrBundleSignature)
	}
	revoked := make(map[string]bool, len(opts.RevokedKeyIDs))
	for _, id := range opts.RevokedKeyIDs {
		if id = strings.TrimSpace(id); id != "" {
			revoked[id] = true
		}
	}

	// (1) Detached Ed25519 signature over the exact SHA256SUMS.txt bytes.
	if len(files.SHA256SUMS) == 0 || len(files.SHA256SUMSsig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: SHA256SUMS.txt or its signature is missing or malformed", ErrBundleSignature)
	}
	var signer *PinnedKey
	revokedSigned := false
	for i := range pins {
		p := &pins[i]
		if len(p.PublicKey) != ed25519.PublicKeySize {
			continue
		}
		if !ed25519.Verify(p.PublicKey, files.SHA256SUMS, files.SHA256SUMSsig) {
			continue
		}
		if revoked[p.KeyID] {
			revokedSigned = true
			continue
		}
		signer = p
		break
	}
	if signer == nil {
		if revokedSigned {
			return nil, fmt.Errorf("%w: SHA256SUMS.txt.sig was produced by a revoked key", ErrBundleRevoked)
		}
		return nil, fmt.Errorf("%w: SHA256SUMS.txt.sig did not verify with any pinned key", ErrBundleSignature)
	}

	// (2) Every SHA256SUMS.txt line must match the supplied bytes.
	sums, err := parseSHA256SUMS(files.SHA256SUMS)
	if err != nil {
		return nil, err
	}
	for _, required := range []string{fileProtocol, fileOperations, fileErrors, fileSpec} {
		if _, ok := sums[required]; !ok {
			return nil, fmt.Errorf("%w: SHA256SUMS.txt does not cover %s", ErrBundleChecksum, required)
		}
	}
	for name, want := range sums {
		data, ok := files.Files[name]
		if !ok {
			return nil, fmt.Errorf("%w: checksummed file %s is missing", ErrBundleChecksum, name)
		}
		if got := SHA256Hex(data); got != want {
			return nil, fmt.Errorf("%w: checksum mismatch for %s", ErrBundleChecksum, name)
		}
	}

	// (3) Parse protocol.json and enforce release/version acceptance.
	b, perr := parseProtocolBundle(files.Files[fileProtocol], signer.KeyID, now, opts.AllowNonOfficial)
	if perr != nil {
		return nil, perr
	}
	b.OperationsRaw = append([]byte(nil), files.Files[fileOperations]...)
	b.ErrorsRaw = append([]byte(nil), files.Files[fileErrors]...)
	b.Spec = append([]byte(nil), files.Files[fileSpec]...)
	if !json.Valid(b.OperationsRaw) || !json.Valid(b.ErrorsRaw) {
		return nil, fmt.Errorf("%w: operations.json or errors.json is not valid JSON", ErrBundleProtocol)
	}
	b.Files = make(map[string][]byte, len(files.Files))
	for k, v := range files.Files {
		b.Files[k] = append([]byte(nil), v...)
	}
	return b, nil
}

// parseProtocolBundle parses protocol.json bytes, verifies release_status and
// the accepted version range and validates disabled[] entries.
func parseProtocolBundle(protocolRaw []byte, signedBy string, now time.Time, allowNonOfficial bool) (*Bundle, error) {
	if len(protocolRaw) == 0 {
		return nil, fmt.Errorf("%w: protocol.json is missing", ErrBundleProtocol)
	}
	var doc Protocol
	if err := json.Unmarshal(protocolRaw, &doc); err != nil {
		return nil, fmt.Errorf("%w: protocol.json cannot be parsed", ErrBundleProtocol)
	}
	if doc.ProtocolMajor < 0 || doc.ProtocolMinor < 0 || doc.SpecPatch < 0 {
		return nil, fmt.Errorf("%w: negative protocol version", ErrBundleProtocol)
	}
	if !ProtocolAllowed(doc.ProtocolMajor, doc.ProtocolMinor) {
		return nil, fmt.Errorf("%w: protocol %s.%s is not accepted (requires major 0 and minor >= 2)",
			ErrBundleProtocol, strconv.Itoa(doc.ProtocolMajor), strconv.Itoa(doc.ProtocolMinor))
	}
	if doc.ReleaseStatus != "official" && !(allowNonOfficial && doc.ReleaseStatus != "") {
		return nil, fmt.Errorf("%w: release_status %q is not official", ErrBundleProtocol, doc.ReleaseStatus)
	}
	for i, d := range doc.Disabled {
		switch d.Kind {
		case DisabledOperation, DisabledE2EESuite, DisabledSigAlg, DisabledTransport, DisabledExperimentalFeature:
		default:
			return nil, fmt.Errorf("%w: disabled[%d] has unknown kind", ErrBundleProtocol, i)
		}
		if d.Target == "" || len(d.Target) > 256 {
			return nil, fmt.Errorf("%w: disabled[%d] has an invalid target", ErrBundleProtocol, i)
		}
	}
	if doc.Disabled == nil {
		doc.Disabled = []DisabledEntry{}
	}
	return &Bundle{
		Protocol:      doc,
		ProtocolRaw:   append([]byte(nil), protocolRaw...),
		BundleSHA256:  "sha256:" + SHA256Hex(protocolRaw),
		SignedByKeyID: signedBy,
		VerifiedAt:    now.UTC(),
	}, nil
}

// ---------------------------------------------------------------- kill switch

func matchDisabledTarget(pattern, name string) bool {
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(name, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == name
}

// TargetDisabled reports whether a disabled[] entry of the given kind matches
// target (trailing-* glob supported for operations).
func (b *Bundle) TargetDisabled(kind, target string) bool {
	if b == nil {
		return false
	}
	for _, d := range b.Protocol.Disabled {
		if d.Kind == kind && matchDisabledTarget(d.Target, target) {
			return true
		}
	}
	return false
}

// OperationDisabled reports whether opName is disabled by disabled[].
func (b *Bundle) OperationDisabled(opName string) bool {
	return b.TargetDisabled(DisabledOperation, opName)
}

// E2EESuiteDisabled reports whether an E2EE suite identifier is disabled.
func (b *Bundle) E2EESuiteDisabled(suite string) bool {
	return b.TargetDisabled(DisabledE2EESuite, suite)
}

// SigAlgDisabled reports whether a signature algorithm is disabled.
func (b *Bundle) SigAlgDisabled(alg string) bool {
	return b.TargetDisabled(DisabledSigAlg, alg)
}

// TransportDisabled reports whether a transport binding is disabled.
func (b *Bundle) TransportDisabled(transport string) bool {
	return b.TargetDisabled(DisabledTransport, transport)
}

// FeatureDisabled reports whether an experimental feature flag is disabled.
func (b *Bundle) FeatureDisabled(name string) bool {
	return b.TargetDisabled(DisabledExperimentalFeature, name)
}

// DisabledTargets returns the disabled[] targets in bundle order. This is the
// value mirrored to /.well-known/suzume-node disabled[] and to
// snp_kill_switch.
func (b *Bundle) DisabledTargets() []string {
	if b == nil {
		return []string{}
	}
	out := make([]string, 0, len(b.Protocol.Disabled))
	for _, d := range b.Protocol.Disabled {
		out = append(out, d.Target)
	}
	return out
}

// ProtocolVersionString returns "major.minor.patch".
func (b *Bundle) ProtocolVersionString() string {
	if b == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d", b.Protocol.ProtocolMajor, b.Protocol.ProtocolMinor, b.Protocol.SpecPatch)
}

// SpecRelease returns the release identifier (for example "v0.2.0").
func (b *Bundle) SpecRelease() string {
	if b == nil {
		return ""
	}
	if b.Protocol.SpecRelease != "" {
		return b.Protocol.SpecRelease
	}
	return ReleaseTag
}

// SignedBundle is the discovery pointer to the official signed release
// bundle, published as /.well-known/suzume-node signed_bundle (SNP v0.2.0 §3).
type SignedBundle struct {
	URL          string `json:"url"`
	SHA256       string `json:"sha256"`
	SigURL       string `json:"sig_url"`
	KeyID        string `json:"key_id"`
	PublicKeyURL string `json:"public_key_url,omitempty"`
}

// OfficialSignedBundleRef returns the v0.2.0 release asset pointer.
func OfficialSignedBundleRef() SignedBundle {
	const base = "https://github.com/SuzumeMCP/suzume-node-protocol"
	return SignedBundle{
		URL:          base + "/releases/download/" + ReleaseTag + "/protocol.json",
		SHA256:       ReleaseProtocolSHA256,
		SigURL:       base + "/releases/download/" + ReleaseTag + "/protocol.json.sig",
		KeyID:        EmbeddedReleaseKeyID,
		PublicKeyURL: base + "/blob/" + ReleaseTag + "/keys/Suzume-Node-Protocol.pub.pem",
	}
}

// CompareProtocol compares two protocol versions. It returns -1 when a<b, 0
// when equal and +1 when a>b. Downgrade refusal uses it against the persisted
// nodes.verified_protocol_* columns.
func CompareProtocol(aMajor, aMinor, aPatch, bMajor, bMinor, bPatch int) int {
	if aMajor != bMajor {
		if aMajor < bMajor {
			return -1
		}
		return 1
	}
	if aMinor != bMinor {
		if aMinor < bMinor {
			return -1
		}
		return 1
	}
	if aPatch != bPatch {
		if aPatch < bPatch {
			return -1
		}
		return 1
	}
	return 0
}
