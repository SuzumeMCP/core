// Package crypto is the L0 cryptography layer: master key (KEK) loading,
// AES-256-GCM key wrapping with AAD binding, server Ed25519 and E2EE P-256
// keys, opaque-token hashing, HMAC-SHA-256, RFC 7638 JWK thumbprints,
// ECDSA P-256 raw r||s signatures, the stdlib crypto/hpke wrapper (fixed
// suite), and JCS hashing.
//
// Dependencies: platform, stdlib (L0).
// PR-01 registers the package layout only; the implementation lands in
// PR-03, PR-06 and PR-10.
package crypto
