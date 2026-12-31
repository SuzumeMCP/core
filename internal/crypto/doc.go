// Package crypto is the L0 cryptography layer. PR-03 implements the pieces
// needed to store server keys and server secrets safely at rest:
//
//   - KEK (master key) loading: a 32-byte key read either from a file
//     (mode 0600 on Unix: group/other permission bits are rejected) or from a
//     systemd credential ($CREDENTIALS_DIRECTORY/suzumemcp.master.key).
//     LoadKEK never creates key material; LoadOrCreateKEK is the explicit
//     one-time helper used by `suzumemcp init`.
//   - AES-256-GCM wrap/unwrap with AAD binding. The AAD ties a ciphertext to
//     its row: "purpose|key_id|kek_version" for server_keys and
//     "server_secrets|name" for server_secrets. A ciphertext moved to another
//     row, purpose or KEK version fails authentication.
//   - Key generation and verification helpers: the server Ed25519 key
//     (snp_server_ed25519) and the E2EE P-256 key (e2ee_p256). The key id is
//     "sha256:" + hex(sha256(SPKI DER)), and a stored private key is verified
//     against that id and its stored SPKI public key byte for byte.
//   - server_secrets values: 32 bytes from the OS CSPRNG.
//
// Secret material (KEK bytes, plaintext private keys, server secret values)
// is never written to errors, logs or String output. Errors only carry fixed
// reasons, key ids (public SHA-256 fingerprints) and non-secret paths.
//
// Later PRs add opaque-token hashing, HMAC-SHA-256, RFC 7638 JWK
// thumbprints, ECDSA P-256 raw r||s signatures, the stdlib crypto/hpke
// wrapper and JCS hashing (PR-06, PR-10).
//
// Dependencies: stdlib and internal/platform only (L0).
package crypto
