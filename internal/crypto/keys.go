package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
)

// server_keys purposes (plan §2.3.1).
const (
	// PurposeSNPServerEd25519 is the server's SNP request-signing key (Ed25519).
	PurposeSNPServerEd25519 = "snp_server_ed25519"
	// PurposeSNPServerP256 is the server's SNP v0.2.0 HTTP-signature signing key
	// (ECDSA P-256, published as a 4-member JWK whose RFC 7638 thumbprint is the
	// SNP `keyid`). It lives in server_keys like every other server key; the old
	// snp_server_keys table is gone (Q1 / H-01).
	PurposeSNPServerP256 = "snp_server_p256"
	// PurposeE2EEP256 is the server's HPKE E2EE key (ECDSA/ECDH P-256).
	PurposeE2EEP256 = "e2ee_p256"
	// PurposeSNPPinnedContract is a pinned SNP contract verification key (no private key).
	PurposeSNPPinnedContract = "snp_pinned_contract"
	// PurposeServerReleasePin is a pinned server release verification key (no private key).
	PurposeServerReleasePin = "server_release_pin"
)

// InitialKeyPurposes is the closed, ordered set of server keys that
// `suzumemcp init` generates exactly once (Q1: snp_server_ed25519,
// snp_server_p256, e2ee_p256). `suzumemcp serve` requires all three active
// rows to exist and decrypt; it never generates them.
var InitialKeyPurposes = []string{
	PurposeSNPServerEd25519,
	PurposeSNPServerP256,
	PurposeE2EEP256,
}

// server_keys algorithms (plan §2.3.1 CHECK constraint).
const (
	AlgEd25519   = "Ed25519"
	AlgECDSAP256 = "ECDSA_P256"
)

// KeyIDPrefix prefixes every server key id.
const KeyIDPrefix = "sha256:"

// ServerSecretSize is the length of every server secret (256 bits).
const ServerSecretSize = 32

// ServerSecretNames is the closed set of server_secrets rows created by
// `suzumemcp init` (plan §2.3.1 CHECK constraint).
var ServerSecretNames = []string{
	"oauth_code_hmac",
	"oauth_wait_hmac",
	"ip_hash_salt",
	"dpop_nonce_hmac",
}

// Key material helpers never include secret bytes in errors.
var (
	// ErrUnsupportedPurpose means the purpose is not one of the server_keys purposes.
	ErrUnsupportedPurpose = errors.New("crypto: unsupported key purpose")
	// ErrKeyParse means a private key could not be parsed as PKCS#8 or has the wrong type.
	ErrKeyParse = errors.New("crypto: private key cannot be parsed")
	// ErrKeyIntegrity means the stored private key does not match its public
	// key or key id (tampering, truncation or a mismatched column).
	ErrKeyIntegrity = errors.New("crypto: key integrity check failed")
)

// IsKnownPurpose reports whether purpose is one of the five server_keys purposes.
func IsKnownPurpose(purpose string) bool {
	switch purpose {
	case PurposeSNPServerEd25519, PurposeSNPServerP256, PurposeE2EEP256, PurposeSNPPinnedContract, PurposeServerReleasePin:
		return true
	default:
		return false
	}
}

// PurposeRequiresPrivateKey reports whether a server_keys row with this purpose
// carries a wrapped private key. The pin purposes are public-key only
// (private_key_enc is NULL by design).
func PurposeRequiresPrivateKey(purpose string) bool {
	switch purpose {
	case PurposeSNPServerEd25519, PurposeSNPServerP256, PurposeE2EEP256:
		return true
	default:
		return false
	}
}

// ExpectedAlg returns the algorithm a purpose must use.
func ExpectedAlg(purpose string) (string, bool) {
	switch purpose {
	case PurposeSNPServerEd25519:
		return AlgEd25519, true
	case PurposeSNPServerP256, PurposeE2EEP256:
		return AlgECDSAP256, true
	default:
		return "", false
	}
}

// IsValidServerSecretName reports whether name is in ServerSecretNames.
func IsValidServerSecretName(name string) bool {
	for _, n := range ServerSecretNames {
		if n == name {
			return true
		}
	}
	return false
}

// KeyIDFromSPKI derives the key id from an SPKI DER public key:
// "sha256:" + lowercase hex(sha256(spkiDER)).
func KeyIDFromSPKI(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return KeyIDPrefix + hex.EncodeToString(sum[:])
}

// GeneratedKey is a freshly generated server key ready to be wrapped.
type GeneratedKey struct {
	Purpose         string
	Alg             string
	KeyID           string
	PublicKey       []byte // SubjectPublicKeyInfo DER
	PrivateKeyPKCS8 []byte // PKCS#8 DER, plaintext until wrapped
}

// Zero wipes the plaintext PKCS#8 bytes.
func (g *GeneratedKey) Zero() {
	if g != nil {
		clear(g.PrivateKeyPKCS8)
	}
}

// GenerateKeyForPurpose generates a fresh server key for purpose.
// Only the three private-key purposes (snp_server_ed25519, snp_server_p256,
// e2ee_p256) can be generated; the pin purposes have no private key.
func GenerateKeyForPurpose(purpose string) (*GeneratedKey, error) {
	switch purpose {
	case PurposeSNPServerEd25519:
		return generateEd25519(purpose)
	case PurposeSNPServerP256, PurposeE2EEP256:
		return generateP256(purpose)
	default:
		return nil, fmt.Errorf("%w: no private key can be generated for %q", ErrUnsupportedPurpose, purpose)
	}
}

func generateEd25519(purpose string) (*GeneratedKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("crypto: generate ed25519 key: %w", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		clear(priv)
		return nil, fmt.Errorf("crypto: marshal ed25519 public key: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	clear(priv)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal ed25519 private key: %w", err)
	}
	return &GeneratedKey{
		Purpose:         purpose,
		Alg:             AlgEd25519,
		KeyID:           KeyIDFromSPKI(spki),
		PublicKey:       spki,
		PrivateKeyPKCS8: pkcs8,
	}, nil
}

func generateP256(purpose string) (*GeneratedKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("crypto: generate P-256 key: %w", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal P-256 public key: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("crypto: marshal P-256 private key: %w", err)
	}
	return &GeneratedKey{
		Purpose:         purpose,
		Alg:             AlgECDSAP256,
		KeyID:           KeyIDFromSPKI(spki),
		PublicKey:       spki,
		PrivateKeyPKCS8: pkcs8,
	}, nil
}

// NewServerSecret returns a fresh 32-byte server secret from the OS CSPRNG.
func NewServerSecret() ([]byte, error) {
	b := make([]byte, ServerSecretSize)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("crypto: generate server secret: %w", err)
	}
	return b, nil
}

// ParsedKey is a verified, parsed private key.
type ParsedKey struct {
	Purpose   string
	Alg       string
	KeyID     string
	PublicKey []byte // SPKI DER (verified equal to the stored public key)
	Ed25519   ed25519.PrivateKey
	ECDSA     *ecdsa.PrivateKey
}

// VerifyPublicKeyID checks keyID == "sha256:" + hex(sha256(publicSPKI)).
func VerifyPublicKeyID(keyID string, publicSPKI []byte) error {
	if len(publicSPKI) == 0 {
		return fmt.Errorf("%w: public key is missing", ErrKeyIntegrity)
	}
	if got := KeyIDFromSPKI(publicSPKI); got != keyID {
		return fmt.Errorf("%w: key id does not match the SPKI fingerprint", ErrKeyIntegrity)
	}
	return nil
}

// ParseAndVerifyPrivateKey parses a PKCS#8 private key for purpose and checks
// that the key belongs to the stored SPKI public key and key id:
//
//   - purpose and alg must be a valid pair,
//   - the PKCS#8 key must be of the algorithm's type (Ed25519 / ECDSA P-256),
//   - the SPKI DER derived from the private key must equal publicSPKI byte for byte,
//   - keyID must equal "sha256:" + hex(sha256(derived SPKI)).
//
// Any mismatch returns ErrKeyIntegrity or ErrKeyParse; error text never
// includes key bytes.
func ParseAndVerifyPrivateKey(purpose, alg, keyID string, publicSPKI, pkcs8 []byte) (*ParsedKey, error) {
	expected, ok := ExpectedAlg(purpose)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedPurpose, purpose)
	}
	if alg != expected {
		return nil, fmt.Errorf("%w: purpose %q requires alg %q", ErrKeyIntegrity, purpose, expected)
	}
	if len(pkcs8) == 0 {
		return nil, fmt.Errorf("%w: private key is missing", ErrKeyIntegrity)
	}
	if len(publicSPKI) == 0 {
		return nil, fmt.Errorf("%w: public key is missing", ErrKeyIntegrity)
	}
	raw, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, ErrKeyParse
	}
	parsed := &ParsedKey{Purpose: purpose, Alg: alg, KeyID: keyID}
	var derivedSPKI []byte
	switch expected {
	case AlgEd25519:
		priv, ok := raw.(ed25519.PrivateKey)
		if !ok || len(priv) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("%w: private key is not an Ed25519 key", ErrKeyParse)
		}
		derivedSPKI, err = x509.MarshalPKIXPublicKey(priv.Public())
		if err != nil {
			return nil, fmt.Errorf("%w: cannot derive the Ed25519 public key", ErrKeyIntegrity)
		}
		parsed.Ed25519 = priv
	case AlgECDSAP256:
		priv, ok := raw.(*ecdsa.PrivateKey)
		if !ok || priv == nil || priv.Curve != elliptic.P256() {
			return nil, fmt.Errorf("%w: private key is not a P-256 key", ErrKeyParse)
		}
		derivedSPKI, err = x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("%w: cannot derive the P-256 public key", ErrKeyIntegrity)
		}
		parsed.ECDSA = priv
	}
	if !bytes.Equal(derivedSPKI, publicSPKI) {
		return nil, fmt.Errorf("%w: private key does not match the stored public key", ErrKeyIntegrity)
	}
	if got := KeyIDFromSPKI(derivedSPKI); got != keyID {
		return nil, fmt.Errorf("%w: key id does not match the SPKI fingerprint", ErrKeyIntegrity)
	}
	parsed.PublicKey = append([]byte(nil), derivedSPKI...)
	return parsed, nil
}
