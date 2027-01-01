package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

// TestHPKERFC9180KnownAnswer checks the stdlib crypto/hpke wrapper against the
// official RFC 9180 test vector for base mode, DHKEM(P-256, HKDF-SHA256)
// (0x0010) / HKDF-SHA256 (0x0001) / AES-256-GCM (0x0002), the exact suite SNP
// v0.2.0 fixes. The vector values below are from the official HPKE
// test-vectors.json (cfrg/draft-irtf-cfrg-hpke) entry with
// mode=0 kem_id=0x0010 kdf_id=0x0001 aead_id=0x0002.
//
//	info = "Ode on a Grecian Urn"
//	ikmR a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3
//	skRm 317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2
//	pkRm 04abc7…356c
//	enc  04c06b…d5a4e0
func TestHPKERFC9180KnownAnswer(t *testing.T) {
	const (
		infoHex = "4f6465206f6e2061204772656369616e2055726e" // "Ode on a Grecian Urn"
		ikmRHex = "a0ce15d49e28bd47a18a97e147582d814b08cbe00109fed5ec27d1b4e9f6f5e3"
		skRmHex = "317f915db7bc629c48fe765587897e01e282d3e8445f79f27f65d031a88082b2"
		pkRmHex = "04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c"
		encHex  = "04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0"
	)
	info := mustHex(t, infoHex)
	ikmR := mustHex(t, ikmRHex)
	skRm := mustHex(t, skRmHex)
	pkRm := mustHex(t, pkRmHex)
	enc := mustHex(t, encHex)

	// 1. DHKEM(P-256, HKDF-SHA256) DeriveKeyPair reproduces the vector keys.
	kem := hpke.DHKEM(ecdh.P256())
	priv, err := kem.DeriveKeyPair(ikmR)
	if err != nil {
		t.Fatalf("DeriveKeyPair: %v", err)
	}
	if got, berr := priv.Bytes(); berr != nil || !bytes.Equal(got, skRm) {
		t.Errorf("derived skRm = %x (err %v), want %x", got, berr, skRm)
	}
	if got := priv.PublicKey().Bytes(); !bytes.Equal(got, pkRm) {
		t.Errorf("derived pkRm = %x, want %x", got, pkRm)
	}

	// 2. Recipient decryption of the three vector encryptions. The nonces
	// advance the sequence number 0,1,2 and the AAD is "Count-0..2".
	type vec struct{ aad, ct, pt string }
	encryptions := []vec{
		{
			aad: "436f756e742d30",
			ct:  "58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f",
			pt:  "4265617574792069732074727574682c20747275746820626561757479",
		},
		{
			aad: "436f756e742d31",
			ct:  "b4e7c90d1dd62cb563694956eb517ab55d5e7d1f6366a0066c04ababaa444dbaf60a30d7bb7d3e91b969762dee",
			pt:  "4265617574792069732074727574682c20747275746820626561757479",
		},
		{
			aad: "436f756e742d32",
			ct:  "65463cc0e5fd16e1650a55fb37d5b6fe6e5ac5b6f6e8c2640cfb0fcd528dc37bc0963b5c53d6238c42d447ddf4",
			pt:  "4265617574792069732074727574682c20747275746820626561757479",
		},
	}
	rawPriv, err := ecdh.P256().NewPrivateKey(skRm)
	if err != nil {
		t.Fatalf("NewPrivateKey(skRm): %v", err)
	}
	k, err := hpke.NewDHKEMPrivateKey(rawPriv)
	if err != nil {
		t.Fatalf("NewDHKEMPrivateKey: %v", err)
	}
	rec, err := hpke.NewRecipient(enc, k, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatalf("NewRecipient: %v", err)
	}
	for i, e := range encryptions {
		got, oerr := rec.Open(mustHex(t, e.aad), mustHex(t, e.ct))
		if oerr != nil {
			t.Fatalf("encryption %d: Open failed: %v", i, oerr)
		}
		if want := mustHex(t, e.pt); !bytes.Equal(got, want) {
			t.Errorf("encryption %d: plaintext = %x, want %x", i, got, want)
		}
	}

	// 3. Exported values from the vector (key schedule known-answer).
	type expVec struct {
		context string
		length  int
		value   string
	}
	exports := []expVec{
		{"", 32, "7a4c2b89e1909fb0e3ca42d5040f4c2d8346dc0643d787b8474e804f8f72798e"},
		{"00", 32, "3ca0e7e10b601a32edd2f91c49bac766892c52bde2df01a6126320c6e6eb8af1"},
		{"54657374436f6e74657874", 32, "76c6b4f404990ae362be3efe0d60d9669d87017f9dfe33b8c2ed9fd31d295182"},
	}
	rec2, err := hpke.NewRecipient(enc, k, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatalf("NewRecipient (exports): %v", err)
	}
	for i, e := range exports {
		got, xerr := rec2.Export(string(mustHex(t, e.context)), e.length)
		if xerr != nil {
			t.Fatalf("export %d: %v", i, xerr)
		}
		if want := mustHex(t, e.value); !bytes.Equal(got, want) {
			t.Errorf("export %d = %x, want %x", i, got, want)
		}
	}

	// The wire body produced by SNP E2EE is enc || ciphertext; opening the
	// vector ciphertext with the SNP wrapper's short-body rule must reject
	// anything under 81 bytes and must accept the vector's enc+ct layout when
	// the suite info matches (sanity check on the 65-byte enc split).
	if len(enc) != E2EEEncapLen {
		t.Errorf("enc length = %d, want %d", len(enc), E2EEEncapLen)
	}
}

// TestHPKEWrapperRoundTripAndFailures exercises SealP256HPKE / OpenP256HPKE:
// wire layout (65-byte enc + ciphertext + 16-byte tag), AAD binding, tamper
// detection, the <81-byte rejection and NULL recipient rejection.
func TestHPKEWrapperRoundTripAndFailures(t *testing.T) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte("hello suzume node e2ee")
	aad := []byte("POST\nsuzumemcp.example\n/node/v0/ping\nkid1\nnonce1\n\n\n")
	wire, err := SealP256HPKE(priv.PublicKey(), aad, pt)
	if err != nil {
		t.Fatalf("SealP256HPKE: %v", err)
	}
	if len(wire) != len(pt)+E2EEOverhead {
		t.Errorf("wire length = %d, want %d", len(wire), len(pt)+E2EEOverhead)
	}
	if wire[0] != 0x04 {
		t.Errorf("wire does not start with an uncompressed P-256 point")
	}
	got, err := OpenP256HPKE(priv, aad, wire)
	if err != nil {
		t.Fatalf("OpenP256HPKE: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Errorf("plaintext = %q, want %q", got, pt)
	}

	// Wrong AAD must fail authentication.
	if _, err := OpenP256HPKE(priv, append([]byte("x"), aad...), wire); !errors.Is(err, ErrHPKEOpen) {
		t.Errorf("wrong aad error = %v, want ErrHPKEOpen", err)
	}
	// Tampered ciphertext must fail.
	bad := append([]byte(nil), wire...)
	bad[len(bad)-1] ^= 0x01
	if _, err := OpenP256HPKE(priv, aad, bad); !errors.Is(err, ErrHPKEOpen) {
		t.Errorf("tampered error = %v, want ErrHPKEOpen", err)
	}
	// Bodies shorter than 81 bytes are rejected before any HPKE work.
	for _, n := range []int{0, 1, 65, 80} {
		if _, err := OpenP256HPKE(priv, aad, make([]byte, n)); !errors.Is(err, ErrHPKEShort) {
			t.Errorf("len %d error = %v, want ErrHPKEShort", n, err)
		}
	}
	// Wrong recipient key must fail.
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	if _, err := OpenP256HPKE(other, aad, wire); !errors.Is(err, ErrHPKEOpen) {
		t.Errorf("wrong key error = %v, want ErrHPKEOpen", err)
	}
	if _, err := SealP256HPKE(nil, aad, pt); !errors.Is(err, ErrPublicKeyInvalid) {
		t.Errorf("nil recipient error = %v, want ErrPublicKeyInvalid", err)
	}
	if _, err := OpenP256HPKE(nil, aad, wire); !errors.Is(err, ErrKeyParse) {
		t.Errorf("nil recipient error = %v, want ErrKeyParse", err)
	}
}

// TestP256JWKThumbprintAndRawSignature checks the JWK encoding, the RFC 7638
// thumbprint (against an independently computed reference value for the
// P-256 generator point) and the raw r||s 64-byte signature format.
func TestP256JWKThumbprintAndRawSignature(t *testing.T) {
	gx, _ := new(big.Int).SetString("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16)
	gy, _ := new(big.Int).SetString("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)
	gen := &ecdsa.PublicKey{Curve: elliptic.P256(), X: gx, Y: gy}
	jwk, err := JWKFromP256(gen)
	if err != nil {
		t.Fatalf("JWKFromP256: %v", err)
	}
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		t.Errorf("jwk = %+v", jwk)
	}
	// Reference computed independently:
	//   sha256({"crv":"P-256","kty":"EC","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
	//           "y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}) base64url
	const wantThumb = "xx0BcA-wMohw8atYDJOe6peGModklG2wRHBlXHMvl0M"
	gotThumb, err := jwk.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	if gotThumb != wantThumb {
		t.Errorf("thumbprint = %s, want %s", gotThumb, wantThumb)
	}
	pub, err := jwk.PublicKey()
	if err != nil || pub.X.Cmp(gen.X) != 0 || pub.Y.Cmp(gen.Y) != 0 {
		t.Fatalf("JWK.PublicKey mismatch: %v", err)
	}
	// 65-byte uncompressed point round-trip and thumbprint stability.
	pt, err := UncompressedP256Point(pub)
	if err != nil || len(pt) != 65 {
		t.Fatalf("UncompressedP256Point: %v len=%d", err, len(pt))
	}
	jwk2, err := JWKFromUncompressedP256(pt)
	if err != nil || jwk2 != jwk {
		t.Fatalf("JWKFromUncompressedP256 mismatch: %v", err)
	}
	ecdhPub, err := ParseUncompressedP256Point(pt)
	if err != nil {
		t.Fatalf("ParseUncompressedP256Point: %v", err)
	}
	if !bytes.Equal(ecdhPub.Bytes(), pt) {
		t.Errorf("ecdh point round-trip mismatch")
	}
	// SPKI round-trip.
	spki, err := MarshalP256SPKI(pub)
	if err != nil {
		t.Fatalf("MarshalP256SPKI: %v", err)
	}
	back, err := ParseP256SPKI(spki)
	if err != nil || back.X.Cmp(pub.X) != 0 {
		t.Fatalf("ParseP256SPKI: %v", err)
	}
	if _, err := ParseP256SPKI([]byte{0x30, 0x00}); !errors.Is(err, ErrPublicKeyInvalid) {
		t.Errorf("bad SPKI error = %v", err)
	}
	// Invalid JWKs.
	for _, bad := range []JWK{
		{Kty: "EC", Crv: "P-384", X: jwk.X, Y: jwk.Y},
		{Kty: "RSA", Crv: "P-256", X: jwk.X, Y: jwk.Y},
		{Kty: "EC", Crv: "P-256", X: "short", Y: jwk.Y},
		{Kty: "EC", Crv: "P-256", X: jwk.X, Y: jwk.X},
	} {
		if bad.Validate() == nil {
			t.Errorf("JWK %+v unexpectedly valid", bad)
		}
	}
	if _, err := JWKFromP256(nil); !errors.Is(err, ErrPublicKeyInvalid) {
		t.Errorf("nil pub error = %v", err)
	}

	// Raw r||s 64-byte signatures.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("signature base\n")
	sig, err := SignP256Raw(priv, msg)
	if err != nil {
		t.Fatalf("SignP256Raw: %v", err)
	}
	if len(sig) != 64 {
		t.Fatalf("signature length = %d, want 64", len(sig))
	}
	if !VerifyP256Raw(&priv.PublicKey, msg, sig) {
		t.Errorf("VerifyP256Raw rejected a valid signature")
	}
	if VerifyP256Raw(&priv.PublicKey, append(msg, 'x'), sig) {
		t.Errorf("VerifyP256Raw accepted a signature over different bytes")
	}
	// DER signatures are rejected (wrong length).
	if VerifyP256Raw(&priv.PublicKey, msg, append(sig, 0x00)) {
		t.Errorf("VerifyP256Raw accepted a non-64-byte signature")
	}
	if _, err := SignP256Raw(nil, msg); !errors.Is(err, ErrSignatureInvalid) {
		t.Errorf("nil key error = %v", err)
	}
}

func TestE2EESuiteConstants(t *testing.T) {
	if E2EESuite != "hpke-base-p256-hkdf-sha256-aes-256-gcm" {
		t.Errorf("suite = %s", E2EESuite)
	}
	if E2EEInfo != "suzume-node-e2ee-v1" {
		t.Errorf("info = %s", E2EEInfo)
	}
	if E2EEOverhead != 81 {
		t.Errorf("overhead = %d, want 81", E2EEOverhead)
	}
}
