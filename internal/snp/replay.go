package snp

import (
	"context"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
)

// SNP v0.2.0 §4 nonce replay protection: every request/response nonce is
// unique per keyid for at least 180 seconds, and the cache never fails open:
// when the store cannot record a fresh nonce (capacity reached or a write
// error) the request is rejected.
const (
	// NonceKindSNP is the nonces.kind for HTTP-signature nonces.
	NonceKindSNP = "snp_nonce"
	// NonceKindPair is the nonces.kind for pairing nonces.
	NonceKindPair = "snp_pair_nonce"
	// ReplayWindowSeconds is the minimum retention of a recorded nonce.
	ReplayWindowSeconds int64 = 180
	// DefaultMaxNonces bounds the live nonce cache per window.
	DefaultMaxNonces = 50000
)

// NonceRecorder is the persistence port implemented by internal/store:
// UseSNPNonce records (kind, keyID, nonceHash) purging expired rows first. It
// returns fresh=false when the nonce is already present (replay) and
// full=true when the live cache already holds maxEntries nonces (the caller
// must fail closed).
type NonceRecorder interface {
	UseSNPNonce(ctx context.Context, kind, keyID, nonceHash string, now, expiresAt int64, maxEntries int) (fresh bool, full bool, err error)
}

// CheckNonce records an authenticated nonce. It must only be called after the
// HTTP signature verified. Failures:
//   - replay within the 180 s window -> 401 NP_AUT203 SIGNATURE_REPLAY
//   - cache full or store error -> 429 NP_SYS801 / 500 NP_SYS803 (fail closed)
func CheckNonce(ctx context.Context, rec NonceRecorder, kind, keyID, nonce string, created, now time.Time, maxEntries int) *errors.Error {
	if rec == nil {
		return npErr("NP_SYS803", "nonce replay cache is unavailable")
	}
	if kind == "" {
		kind = NonceKindSNP
	}
	if maxEntries <= 0 {
		maxEntries = DefaultMaxNonces
	}
	expires := created.Unix()
	if now.Unix() > expires {
		expires = now.Unix()
	}
	expires += ReplayWindowSeconds
	hash := SHA256Hex([]byte(nonce))
	fresh, full, err := rec.UseSNPNonce(ctx, kind, keyID, hash, now.Unix(), expires, maxEntries)
	if err != nil {
		return npErr("NP_SYS803", "nonce replay cache write failed")
	}
	if full {
		// Never evict an old nonce to admit a new one: reject instead.
		return npErr("NP_SYS801", "nonce replay cache is full; retry later")
	}
	if !fresh {
		return npErr("NP_AUT203", "signature nonce was already used for this keyid")
	}
	return nil
}
