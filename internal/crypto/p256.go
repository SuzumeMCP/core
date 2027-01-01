package crypto

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// SNP v0.2.0 §15: signing keys are ECDSA P-256 published as a 4-member JWK
// {"crv","kty","x","y"}, and both the HTTP-signature `keyid` and the E2EE
// `kid` are the RFC 7638 thumbprint: unpadded base64url(SHA-256(canonical
// JSON with lexicographically sorted members and no whitespace)).
const (
	// JWK curve and key type for every SNP key.
	JWKKeyTypeEC   = "EC"
	JWKCurveP256   = "P-256"
	p256CoordBytes = 32
	p256SigBytes   = 64
)

// JWK is the SNP EC P-256 JSON Web Key: exactly the four required members.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// Errors returned by the P-256 helpers. None carries key material.
var (
	// ErrJWKInvalid means a JWK is not an EC P-256 key with 32-byte
	// base64url coordinates lying on the curve.
	ErrJWKInvalid = errors.New("crypto: invalid P-256 JWK")
	// ErrPublicKeyInvalid means a P-256 public key encoding is malformed.
	ErrPublicKeyInvalid = errors.New("crypto: invalid P-256 public key")
	// ErrSignatureInvalid means a raw r||s signature is malformed.
	ErrSignatureInvalid = errors.New("crypto: invalid P-256 signature")
)

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func padP256Coordinate(n *big.Int) []byte {
	out := make([]byte, p256CoordBytes)
	if n != nil {
		n.FillBytes(out)
	}
	return out
}

// JWKFromP256 returns the 4-member JWK of pub.
func JWKFromP256(pub *ecdsa.PublicKey) (JWK, error) {
	if pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil || !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return JWK{}, ErrPublicKeyInvalid
	}
	return JWK{
		Kty: JWKKeyTypeEC,
		Crv: JWKCurveP256,
		X:   b64url(padP256Coordinate(pub.X)),
		Y:   b64url(padP256Coordinate(pub.Y)),
	}, nil
}

// (j JWK) Validate checks the fixed members and that the point lies on P-256.
func (j JWK) Validate() error {
	if j.Kty != JWKKeyTypeEC || j.Crv != JWKCurveP256 {
		return ErrJWKInvalid
	}
	xb, err := base64.RawURLEncoding.DecodeString(j.X)
	if err != nil || len(xb) != p256CoordBytes {
		return ErrJWKInvalid
	}
	yb, err := base64.RawURLEncoding.DecodeString(j.Y)
	if err != nil || len(yb) != p256CoordBytes {
		return ErrJWKInvalid
	}
	// Uncompressed point 0x04 || X || Y through the validated ECDH parser.
	uncompressed := make([]byte, 0, 65)
	uncompressed = append(uncompressed, 0x04)
	uncompressed = append(uncompressed, xb...)
	uncompressed = append(uncompressed, yb...)
	if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
		return ErrJWKInvalid
	}
	return nil
}

// PublicKey returns the ECDSA P-256 public key of the JWK.
func (j JWK) PublicKey() (*ecdsa.PublicKey, error) {
	if err := j.Validate(); err != nil {
		return nil, err
	}
	xb, _ := base64.RawURLEncoding.DecodeString(j.X)
	yb, _ := base64.RawURLEncoding.DecodeString(j.Y)
	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}, nil
}

// ECDHPublicKey returns the ECDH view of the JWK (for HPKE).
func (j JWK) ECDHPublicKey() (*ecdh.PublicKey, error) {
	pub, err := j.PublicKey()
	if err != nil {
		return nil, err
	}
	return pub.ECDH()
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint of the JWK as unpadded
// base64url (43 characters): the SNP `keyid` / `kid` value.
func (j JWK) Thumbprint() (string, error) {
	if err := j.Validate(); err != nil {
		return "", err
	}
	// RFC 7638: only the required members, lexicographically sorted, with no
	// whitespace: {"crv":"P-256","kty":"EC","x":"...","y":"..."}.
	canonical := `{"crv":"` + JWKCurveP256 + `","kty":"` + JWKKeyTypeEC + `","x":"` + j.X + `","y":"` + j.Y + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return b64url(sum[:]), nil
}

// JWKThumbprintP256 returns the RFC 7638 thumbprint of pub.
func JWKThumbprintP256(pub *ecdsa.PublicKey) (string, error) {
	j, err := JWKFromP256(pub)
	if err != nil {
		return "", err
	}
	return j.Thumbprint()
}

// JWKFromUncompressedP256 builds the JWK from a 65-byte uncompressed point
// (0x04 || X || Y), the format stored in node_e2ee.public_key.
func JWKFromUncompressedP256(point []byte) (JWK, error) {
	if len(point) != 65 || point[0] != 0x04 {
		return JWK{}, ErrPublicKeyInvalid
	}
	return JWK{
		Kty: JWKKeyTypeEC,
		Crv: JWKCurveP256,
		X:   b64url(point[1:33]),
		Y:   b64url(point[33:65]),
	}, nil
}

// UncompressedP256Point returns the 65-byte uncompressed point of pub.
func UncompressedP256Point(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil || !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, ErrPublicKeyInvalid
	}
	out := make([]byte, 0, 65)
	out = append(out, 0x04)
	out = append(out, padP256Coordinate(pub.X)...)
	out = append(out, padP256Coordinate(pub.Y)...)
	return out, nil
}

// ParseUncompressedP256Point parses a 65-byte uncompressed P-256 point into
// its ECDH public key.
func ParseUncompressedP256Point(point []byte) (*ecdh.PublicKey, error) {
	if len(point) != 65 || point[0] != 0x04 {
		return nil, ErrPublicKeyInvalid
	}
	pub, err := ecdh.P256().NewPublicKey(point)
	if err != nil {
		return nil, ErrPublicKeyInvalid
	}
	return pub, nil
}

// UncompressedPointECDH returns the 65-byte uncompressed point of pub.
func UncompressedPointECDH(pub *ecdh.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, ErrPublicKeyInvalid
	}
	b := pub.Bytes()
	if len(b) != 65 || b[0] != 0x04 {
		return nil, ErrPublicKeyInvalid
	}
	return append([]byte(nil), b...), nil
}

// MarshalP256SPKI encodes a P-256 public key as SubjectPublicKeyInfo DER.
func MarshalP256SPKI(pub *ecdsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return nil, ErrPublicKeyInvalid
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, ErrPublicKeyInvalid
	}
	return der, nil
}

// ParseP256SPKI parses a SubjectPublicKeyInfo DER public key and accepts only
// ECDSA P-256.
func ParseP256SPKI(der []byte) (*ecdsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, ErrPublicKeyInvalid
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil || !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, ErrPublicKeyInvalid
	}
	return pub, nil
}

// SignP256Raw signs message with ECDSA P-256 / SHA-256 and returns the raw
// 64-byte r||s signature required by SNP v0.2.0 (ASN.1 DER is never emitted).
func SignP256Raw(priv *ecdsa.PrivateKey, message []byte) ([]byte, error) {
	if priv == nil || priv.Curve != elliptic.P256() || priv.D == nil {
		return nil, ErrSignatureInvalid
	}
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, fmt.Errorf("crypto: sign P-256: %w", err)
	}
	out := make([]byte, p256SigBytes)
	r.FillBytes(out[:p256CoordBytes])
	s.FillBytes(out[p256CoordBytes:])
	return out, nil
}

// VerifyP256Raw verifies a raw 64-byte r||s ECDSA P-256 / SHA-256 signature
// over message. Any other length (including ASN.1 DER) is rejected.
func VerifyP256Raw(pub *ecdsa.PublicKey, message, sig []byte) bool {
	if pub == nil || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil || len(sig) != p256SigBytes {
		return false
	}
	digest := sha256.Sum256(message)
	r := new(big.Int).SetBytes(sig[:p256CoordBytes])
	s := new(big.Int).SetBytes(sig[p256CoordBytes:])
	if r.Sign() <= 0 || s.Sign() <= 0 {
		return false
	}
	return ecdsa.Verify(pub, digest[:], r, s)
}

// MarshalJWK returns the compact JSON encoding of the JWK (member order as
// defined by the struct: kty, crv, x, y).
func (j JWK) MarshalJSONBytes() ([]byte, error) {
	if err := j.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(j)
}
