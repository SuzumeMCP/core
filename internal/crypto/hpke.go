package crypto

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"fmt"
)

// SNP v0.2.0 §5 HPKE construction: RFC 9180 base mode with suite
// DHKEM(P-256, HKDF-SHA256) (0x0010) / HKDF-SHA256 (0x0001) / AES-256-GCM
// (0x0002), fixed info "suzume-node-e2ee-v1". Only the Go standard library
// crypto/hpke implementation is used (no external HPKE library exists in
// go.mod).
const (
	// E2EESuite is the SNP v0.2.0 e2ee_suites identifier.
	E2EESuite = "hpke-base-p256-hkdf-sha256-aes-256-gcm"
	// E2EEInfo is the fixed HPKE info string of SNP v0.2.0 §5.
	E2EEInfo = "suzume-node-e2ee-v1"
	// E2EEEncapLen is the length of the HPKE encapsulated key `enc`
	// (65-byte uncompressed P-256 point).
	E2EEEncapLen = 65
	// E2EETagLen is the AES-256-GCM tag length in bytes.
	E2EETagLen = 16
	// E2EEOverhead is the wire overhead of an encrypted body: 65-byte enc
	// plus the 16-byte GCM tag (bodies shorter than this are rejected).
	E2EEOverhead = E2EEEncapLen + E2EETagLen
)

// HPKE failures. They never carry plaintext, key or ciphertext bytes.
var (
	// ErrHPKEShort means an encrypted body is shorter than 81 bytes (65-byte
	// enc + 16-byte GCM tag).
	ErrHPKEShort = errors.New("crypto: hpke ciphertext is shorter than the minimum body")
	// ErrHPKEOpen means authenticated decryption failed (wrong key, wrong
	// AAD or corrupted ciphertext).
	ErrHPKEOpen = errors.New("crypto: hpke decryption failed")
	// ErrHPKESeal means encryption failed.
	ErrHPKESeal = errors.New("crypto: hpke encryption failed")
)

// SealP256HPKE encrypts plaintext to the recipient's P-256 public key with
// RFC 9180 base mode (DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 /
// AES-256-GCM) and the SNP info string. It returns the wire body:
// 65-byte `enc` concatenated with the ciphertext (which ends with the
// 16-byte AES-GCM tag). aad is the SNP E2EE associated data.
func SealP256HPKE(recipient *ecdh.PublicKey, aad, plaintext []byte) ([]byte, error) {
	if recipient == nil {
		return nil, ErrPublicKeyInvalid
	}
	pk, err := hpke.NewDHKEMPublicKey(recipient)
	if err != nil {
		return nil, ErrHPKESeal
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(E2EEInfo))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHPKESeal, err)
	}
	ct, err := sender.Seal(aad, plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHPKESeal, err)
	}
	out := make([]byte, 0, len(enc)+len(ct))
	out = append(out, enc...)
	out = append(out, ct...)
	return out, nil
}

// OpenP256HPKE decrypts a wire body produced by SealP256HPKE with the
// recipient's P-256 private key and the same aad. A body shorter than
// E2EEOverhead bytes is rejected immediately (NP_CRP303).
func OpenP256HPKE(recipient *ecdh.PrivateKey, aad, wire []byte) ([]byte, error) {
	if recipient == nil {
		return nil, ErrKeyParse
	}
	if len(wire) < E2EEOverhead {
		return nil, ErrHPKEShort
	}
	key, err := hpke.NewDHKEMPrivateKey(recipient)
	if err != nil {
		return nil, ErrHPKEOpen
	}
	rec, err := hpke.NewRecipient(wire[:E2EEEncapLen], key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(E2EEInfo))
	if err != nil {
		return nil, ErrHPKEOpen
	}
	pt, err := rec.Open(aad, wire[E2EEEncapLen:])
	if err != nil {
		return nil, ErrHPKEOpen
	}
	return pt, nil
}
