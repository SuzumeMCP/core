// Package nodes is the L2 domain for SNP v0.2.0 Node pairing (commit-reveal,
// confirmation code, approval), node_key rotation, heartbeat, E2EE
// negotiation state, and the verified signed-bundle / kill-switch state.
//
// Dependencies: store, snp, crypto, platform, errors (L0-L1).
package nodes

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	stderrors "errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	svcrypto "github.com/SuzumeMCP/server/internal/crypto"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

const (
	// purposeSNPServerP256 is the AAD purpose bound to wrapped server SNP
	// signing keys in snp_server_keys.
	purposeSNPServerP256 = "snp_server_p256"

	// PairingTTLSeconds is the fixed 600 s pairing deadline.
	PairingTTLSeconds int64 = 600
	// DefaultPendingPairingMax is the pending pairing queue cap.
	DefaultPendingPairingMax = 128
	// DefaultE2EEPolicy is the Server's default E2EE policy (supported=true).
	DefaultE2EEPolicy = snp.PolicyPrefer
	// E2EEGraceSeconds is the e2ee_key rotation grace period.
	E2EEGraceSeconds int64 = 300
	// SupportedProtocolWire is the only SNP wire version this server offers.
	SupportedProtocolWire = "0.2"
	// DefaultHeartbeatSec / PollWaitSec / OfflineStopSec are the advertised
	// default limits when the bundle carries none.
	DefaultHeartbeatSec   = 15
	DefaultPollWaitSec    = 30
	DefaultOfflineStopSec = 45
	// MaxPairingNameRunes is the spec maximum of POST /pair name.
	MaxPairingNameRunes = 64
)

// serverSigner is the Server's SNP v0.2.0 signing key (server_key, ECDSA
// P-256, keyid = RFC 7638 JWK thumbprint).
type serverSigner struct {
	keyID string
	jwk   svcrypto.JWK
	priv  *ecdsa.PrivateKey
}

// Options configures NewService.
type Options struct {
	Store *store.Store
	Clock platform.Clock
	// KEK unwraps/wraps the Server SNP signing key (snp_server_keys).
	KEK *svcrypto.KEK
	// ServerKeys supplies the Server E2EE P-256 key (e2ee_p256). Required.
	ServerKeys *store.ActiveKeys
	// E2EEPolicy is the Server's E2EE policy: off | prefer | require.
	// Default prefer.
	E2EEPolicy string
	// PinnedKeys overrides the embedded pin list (nil = embedded v0.2.0 key).
	PinnedKeys []snp.PinnedKey
	// ExtraRevokedKeyIDs are additional revoked bundle key ids merged with the
	// revoked_key_ids table.
	ExtraRevokedKeyIDs []string
	// SignedBundleRef overrides the discovery signed_bundle pointer used by
	// ReloadSecurity (default: the official v0.2.0 release assets).
	SignedBundleRef *snp.SignedBundle
	// FetchBundle overrides the remote signed bundle fetch (tests). When nil
	// snp.FetchSignedBundle is used.
	FetchBundle func(ctx context.Context, ref snp.SignedBundle, opts snp.FetchOptions) (*snp.Bundle, error)
	// PendingPairingMax overrides pending_pairing_max (default 128).
	PendingPairingMax int
	// PairingClosed refuses new POST /pair with 403 NP_AUT205 (pairing: "closed").
	PairingClosed bool
	// IDGen overrides the ID generator (tests).
	IDGen *platform.Generator
}

// Service is the Node domain service. It is safe for concurrent use.
type Service struct {
	st           *store.Store
	clock        platform.Clock
	kek          *svcrypto.KEK
	gen          *platform.Generator
	signer       *serverSigner
	next         *serverSigner
	e2eePriv     *ecdh.PrivateKey
	e2eeKid      string
	e2eeJWK      svcrypto.JWK
	e2eePubPoint []byte
	e2eePolicy   string

	pendingMax    int
	pairingClosed bool

	mu           sync.RWMutex
	bundle       *snp.Bundle
	pins         []snp.PinnedKey
	extraRevoked []string
	ref          snp.SignedBundle
	fetchFn      func(ctx context.Context, ref snp.SignedBundle, opts snp.FetchOptions) (*snp.Bundle, error)

	// e2eeRecheck is set when E2EE-relevant server state changes.
	e2eeRecheck bool
}

func npErr(code, detail string) *errors.Error { return errors.New(code).WithDetail(detail) }

// NewService builds the Node service and performs the fail-closed startup
// checks: the embedded SNP bundle must verify (disabled[] is synced into
// snp_kill_switch and snp_bundle_state, downgrade refused) and the Server
// SNP signing key / E2EE key must decrypt and verify. Any failure means the
// server must refuse to start.
func NewService(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, fmt.Errorf("nodes: store is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	if opts.KEK == nil {
		return nil, fmt.Errorf("nodes: KEK is required for the SNP server signing key")
	}
	if opts.ServerKeys == nil || opts.ServerKeys.E2EEP256.ECDSA == nil {
		return nil, fmt.Errorf("nodes: the active e2ee_p256 server key is required")
	}
	policy := strings.ToLower(strings.TrimSpace(opts.E2EEPolicy))
	if policy == "" {
		policy = DefaultE2EEPolicy
	}
	switch policy {
	case snp.PolicyOff, snp.PolicyPrefer, snp.PolicyRequire:
	default:
		return nil, fmt.Errorf("nodes: invalid E2EE policy %q", policy)
	}
	gen := opts.IDGen
	if gen == nil {
		gen = platform.NewGenerator(clock)
	}
	s := &Service{
		st:            opts.Store,
		clock:         clock,
		kek:           opts.KEK,
		gen:           gen,
		e2eePolicy:    policy,
		pendingMax:    opts.PendingPairingMax,
		pairingClosed: opts.PairingClosed,
		pins:          opts.PinnedKeys,
		extraRevoked:  append([]string(nil), opts.ExtraRevokedKeyIDs...),
		fetchFn:       opts.FetchBundle,
	}
	if s.pendingMax <= 0 {
		s.pendingMax = DefaultPendingPairingMax
	}
	if opts.SignedBundleRef != nil {
		s.ref = *opts.SignedBundleRef
	} else {
		s.ref = snp.OfficialSignedBundleRef()
	}

	// Server E2EE key: derived from the active e2ee_p256 key.
	e2eePriv, err := opts.ServerKeys.E2EEP256.ECDSA.ECDH()
	if err != nil {
		return nil, fmt.Errorf("nodes: e2ee_p256 key cannot be used for HPKE")
	}
	jwk, err := svcrypto.JWKFromP256(&opts.ServerKeys.E2EEP256.ECDSA.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("nodes: e2ee_p256 key is not a valid P-256 key")
	}
	kid, err := jwk.Thumbprint()
	if err != nil {
		return nil, fmt.Errorf("nodes: e2ee_p256 thumbprint failed")
	}
	point, err := svcrypto.UncompressedP256Point(&opts.ServerKeys.E2EEP256.ECDSA.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("nodes: e2ee_p256 point encoding failed")
	}
	s.e2eePriv, s.e2eeKid, s.e2eeJWK, s.e2eePubPoint = e2eePriv, kid, jwk, point

	ctx := context.Background()

	// Server SNP signing key: load+decrypt or create once.
	signer, err := s.loadOrCreateSigner(ctx)
	if err != nil {
		return nil, err
	}
	s.signer = signer
	if next, nerr := s.st.SNPServerKeyGet(ctx, store.KeyStatusNext); nerr == nil {
		opened, oerr := s.openSigner(next)
		if oerr != nil {
			return nil, oerr
		}
		s.next = opened
	} else if !store.IsKind(nerr, store.KindNotFound) {
		return nil, nerr
	}

	// Embedded bundle verification (fail-closed) + state sync.
	if err := s.verifyAndApplyBundle(ctx, nil, true); err != nil {
		return nil, err
	}
	return s, nil
}

// loadOrCreateSigner loads the active snp_server_keys row (reusing the
// verified AK... no: it decrypts with KEK and verifies key material). A
// missing row is created once; an existing row that cannot be decrypted or
// verified is an error (never regenerated).
func (s *Service) loadOrCreateSigner(ctx context.Context) (*serverSigner, error) {
	rec, err := s.st.SNPServerKeyGet(ctx, store.KeyStatusActive)
	if err == nil {
		return s.openSigner(rec)
	}
	if !store.IsKind(err, store.KindNotFound) {
		return nil, err
	}
	priv, gerr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if gerr != nil {
		return nil, fmt.Errorf("nodes: generate SNP server signing key")
	}
	spki, err := svcrypto.MarshalP256SPKI(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("nodes: encode SNP server signing key")
	}
	jwk, err := svcrypto.JWKFromP256(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("nodes: encode SNP server signing JWK")
	}
	keyID, err := jwk.Thumbprint()
	if err != nil {
		return nil, fmt.Errorf("nodes: compute SNP server signing key id")
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("nodes: marshal SNP server signing key")
	}
	enc, err := svcrypto.WrapServerKey(s.kek, purposeSNPServerP256, keyID, store.DefaultKEKVersion, pkcs8)
	clear(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("nodes: wrap SNP server signing key")
	}
	rec = store.SNPServerKey{
		KeyID: keyID, PublicKey: spki, PrivateKeyEnc: enc, KEKVersion: store.DefaultKEKVersion,
		Status: store.KeyStatusActive, CreatedAt: s.clock.Now().Unix(),
	}
	if ierr := s.st.SNPServerKeyInsert(ctx, rec); ierr != nil {
		if store.IsKind(ierr, store.KindConstraint) {
			// Another start created it concurrently: load and verify.
			existing, gerr := s.st.SNPServerKeyGet(ctx, store.KeyStatusActive)
			if gerr != nil {
				return nil, ierr
			}
			return s.openSigner(existing)
		}
		return nil, ierr
	}
	return &serverSigner{keyID: keyID, jwk: jwk, priv: priv}, nil
}

// openSigner unwraps and verifies a stored SNP server signing key. Any
// failure (wrong KEK, tampered ciphertext, mismatch) is fail-closed.
func (s *Service) openSigner(rec store.SNPServerKey) (*serverSigner, error) {
	if rec.Alg != "ecdsa-p256-sha256" {
		return nil, fmt.Errorf("nodes: unsupported SNP server key alg")
	}
	pkcs8, err := svcrypto.UnwrapServerKey(s.kek, purposeSNPServerP256, rec.KeyID, rec.KEKVersion, rec.PrivateKeyEnc)
	if err != nil {
		return nil, fmt.Errorf("nodes: SNP server signing key cannot be decrypted with the configured KEK")
	}
	parsed, perr := x509.ParsePKCS8PrivateKey(pkcs8)
	clear(pkcs8)
	if perr != nil {
		return nil, fmt.Errorf("nodes: SNP server signing key cannot be parsed")
	}
	priv, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || priv == nil || priv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("nodes: SNP server signing key is not ECDSA P-256")
	}
	spki, err := svcrypto.MarshalP256SPKI(&priv.PublicKey)
	if err != nil || !bytes.Equal(spki, rec.PublicKey) {
		return nil, fmt.Errorf("nodes: SNP server signing key does not match its stored public key")
	}
	jwk, err := svcrypto.JWKFromP256(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("nodes: SNP server signing key JWK failed")
	}
	keyID, err := jwk.Thumbprint()
	if err != nil || keyID != rec.KeyID {
		return nil, fmt.Errorf("nodes: SNP server signing key id does not match its thumbprint")
	}
	return &serverSigner{keyID: keyID, jwk: jwk, priv: priv}, nil
}

// ---------------------------------------------------------------- accessors

// ServerKey returns the active server_key id and private key.
func (s *Service) ServerKey() (keyID string, priv *ecdsa.PrivateKey) {
	return s.signer.keyID, s.signer.priv
}

// ServerKeyJWK returns the active server_key JWK.
func (s *Service) ServerKeyJWK() svcrypto.JWK { return s.signer.jwk }

// ServerKeyID returns the active server_key key id (thumbprint).
func (s *Service) ServerKeyID() string { return s.signer.keyID }

// NextServerKey returns the next_server_key JWK when one is staged.
func (s *Service) NextServerKey() *svcrypto.JWK {
	if s.next == nil {
		return nil
	}
	j := s.next.jwk
	return &j
}

// ServerE2EEKey returns the server e2ee kid, private key, JWK and point.
func (s *Service) ServerE2EEKey() (kid string, priv *ecdh.PrivateKey, jwk svcrypto.JWK, point []byte) {
	return s.e2eeKid, s.e2eePriv, s.e2eeJWK, append([]byte(nil), s.e2eePubPoint...)
}

// ServerPeerState returns the Server's E2EE declaration.
func (s *Service) ServerPeerState() snp.PeerState {
	return snp.PeerState{Supported: true, Policy: s.e2eePolicy}
}

// PairingClosed reports whether new pairings are refused.
func (s *Service) PairingClosed() bool { return s.pairingClosed }

// PendingPairingMax returns the pending pairing queue cap.
func (s *Service) PendingPairingMax() int { return s.pendingMax }

// SupportedProtocolVersions returns the SNP wire versions offered.
func (s *Service) SupportedProtocolVersions() []string { return []string{SupportedProtocolWire} }

// now returns the current time.
func (s *Service) now() time.Time { return s.clock.Now().UTC() }

// LookupNodeKey resolves an HTTP-signature keyid to the Node's active P-256
// public key. Unknown key ids return (nil, nil) so the caller answers 401
// NP_AUT201; revoked nodes/keys return NP_AUT201.
func (s *Service) LookupNodeKey(ctx context.Context, keyID string) (*ecdsa.PublicKey, *errors.Error) {
	if strings.TrimSpace(keyID) == "" {
		return nil, nil
	}
	ref, err := s.st.NodeKeyByKeyID(ctx, keyID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, nil
		}
		return nil, npErr("NP_SYS803", "node key lookup failed")
	}
	if ref.NodeStatus != "active" || ref.KeyStatus != store.KeyStatusActive || ref.Alg != "ecdsa-p256-sha256" {
		return nil, npErr("NP_AUT201", "keyid is not an active key of an approved node")
	}
	pub, perr := svcrypto.ParseP256SPKI(ref.PublicKey)
	if perr != nil {
		return nil, npErr("NP_AUT201", "node key is not a valid P-256 key")
	}
	return pub, nil
}

// PairingKey resolves the node_key of a revealed pairing for GET /pair/{id}
// and the reveal request signature. A pre-reveal pairing answers 401
// NP_AUT201; an expired or discarded pairing answers 410 NP_AUT206.
func (s *Service) PairingKey(ctx context.Context, pairingID, keyID string) (*ecdsa.PublicKey, *errors.Error) {
	if _, e := s.expirePairing(ctx, pairingID); e != nil {
		return nil, e
	}
	p, err := s.st.PairingGet(ctx, pairingID)
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, npErr("NP_AUT206", "pairing is expired or unknown")
		}
		return nil, npErr("NP_SYS803", "pairing lookup failed")
	}
	if p.Status == store.PairingExpired || p.Status == store.PairingDiscarded {
		return nil, npErr("NP_AUT206", "pairing is expired or discarded")
	}
	if p.NodeKey == "" {
		return nil, npErr("NP_AUT201", "pairing has not been revealed yet")
	}
	spki, derr := decodeB64URL(p.NodeKey)
	if derr != nil {
		return nil, npErr("NP_AUT201", "pairing node_key is invalid")
	}
	pub, perr := svcrypto.ParseP256SPKI(spki)
	if perr != nil {
		return nil, npErr("NP_AUT201", "pairing node_key is invalid")
	}
	thumb, terr := svcrypto.JWKThumbprintP256(pub)
	if terr != nil || thumb != keyID {
		return nil, npErr("NP_AUT201", "signature keyid is not the pairing node_key")
	}
	return pub, nil
}

// AcceptNodeProtocol validates a Node-Protocol header value against the
// offered wire version, persists newly verified versions on the node and
// refuses downgrades (nodes.verified_protocol_* is monotonic).
func (s *Service) AcceptNodeProtocol(ctx context.Context, nodeID, header string) *errors.Error {
	header = strings.TrimSpace(header)
	if header == "" {
		return nil
	}
	major, minor, patch, ok := parseNodeProtocol(header)
	if !ok {
		return npErr("NP_TRN105", "Node-Protocol header is malformed; supported_versions: [0.2]")
	}
	if !snp.ProtocolAllowed(major, minor) || major != 0 || (minor != 2 && minor != 3) {
		return npErr("NP_TRN105", "Node-Protocol version is not supported; supported_versions: [0.2]")
	}
	node, err := s.st.NodeGet(ctx, nodeID)
	if err != nil {
		return npErr("NP_AUT201", "node is not available")
	}
	if snp.CompareProtocol(major, minor, patch, node.VerifiedMajor, node.VerifiedMinor, node.VerifiedPatch) < 0 {
		return npErr("NP_TRN105", "protocol downgrade refused; verified protocol is newer")
	}
	if snp.CompareProtocol(major, minor, patch, node.VerifiedMajor, node.VerifiedMinor, node.VerifiedPatch) > 0 {
		if err := s.st.NodeSetVerifiedProtocol(ctx, nodeID, major, minor, patch); err != nil {
			return npErr("NP_SYS803", "failed to persist verified protocol")
		}
	}
	return nil
}

// parseNodeProtocol parses "major.minor" or "major.minor.patch".
func parseNodeProtocol(v string) (major, minor, patch int, ok bool) {
	parts := strings.Split(v, ".")
	if len(parts) != 2 && len(parts) != 3 {
		return 0, 0, 0, false
	}
	vals := make([]int, 3)
	for i, p := range parts {
		if p == "" || len(p) > 3 {
			return 0, 0, 0, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return 0, 0, 0, false
		}
		vals[i] = n
	}
	return vals[0], vals[1], vals[2], true
}

func decodeB64URL(s string) ([]byte, error) {
	return base64RawURLDecode(s)
}

// isConstraint reports whether err is a store constraint/conflict error.
func isConflict(err error) bool {
	return store.IsKind(err, store.KindConflict) || store.IsKind(err, store.KindConstraint)
}

var _ = stderrors.Is

// UseSNPNonce adapts the store nonce table to snp.NonceRecorder so
// entry/nodev0 can enforce single-use HTTP-signature nonces (180 s window,
// fail-closed when the cache is full).
func (s *Service) UseSNPNonce(ctx context.Context, kind, keyID, nonceHash string, now, expiresAt int64, maxEntries int) (bool, bool, error) {
	return s.st.UseSNPNonce(ctx, kind, keyID, nonceHash, now, expiresAt, maxEntries)
}
