package platform

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
)

// OpaqueTokenBytes is the entropy carried by an opaque token (256 bits).
const OpaqueTokenBytes = 32

const (
	// code8Space is the number of values an 8-digit decimal code covers ([0, 10^8)).
	code8Space = 100_000_000
	// code8Limit is the largest multiple of code8Space that fits in a uint32.
	// Uniform 32-bit draws at or above it are rejected (rejection sampling), so
	// every code from 00000000 to 99999999 is equally likely.
	code8Limit = uint64(1<<32) - uint64(1<<32)%code8Space
)

// NewOpaqueToken returns a fresh 256-bit opaque token encoded as unpadded
// base64url (43 characters). It is used for bearer tokens, refresh tokens,
// session IDs and other secrets that must be unguessable.
func NewOpaqueToken() (string, error) { return newOpaqueTokenFrom(rand.Reader) }

func newOpaqueTokenFrom(r io.Reader) (string, error) {
	var b [OpaqueTokenBytes]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", fmt.Errorf("platform: read random bytes for opaque token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// NewCode8 returns a uniformly random 8-digit decimal code, zero-padded to
// exactly 8 characters ("00000000" through "99999999"), for the two-step OAuth
// approval flow.
func NewCode8() (string, error) { return newCode8From(rand.Reader) }

func newCode8From(r io.Reader) (string, error) {
	var b [4]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", fmt.Errorf("platform: read random bytes for code: %w", err)
		}
		v := uint64(binary.BigEndian.Uint32(b[:]))
		if v >= code8Limit {
			continue // biased upper tail: draw again
		}
		return formatCode8(uint32(v % code8Space)), nil
	}
}

// formatCode8 renders v (0 <= v < 10^8) as exactly 8 zero-padded decimal digits.
func formatCode8(v uint32) string { return fmt.Sprintf("%08d", v) }

// NewNonce returns n cryptographically random bytes encoded as unpadded
// base64url. It is used for DPoP, HTTP-signature and pairing nonces.
func NewNonce(n int) (string, error) { return newNonceFrom(rand.Reader, n) }

func newNonceFrom(r io.Reader, n int) (string, error) {
	if n <= 0 {
		return "", fmt.Errorf("platform: nonce size must be positive, got %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", fmt.Errorf("platform: read random bytes for nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
