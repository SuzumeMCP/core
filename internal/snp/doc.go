// Package snp is the L0 Suzume Node Protocol v0.2.0 contract library: signed
// bundle verification, the 22 official operations and their operation
// hashes, NP error codes, manifest hashing, RFC 9421 HTTP signatures,
// RFC 9530 Content-Digest, nonce replay windows, and HPKE E2EE envelopes.
//
// Dependencies: platform, errors, crypto (L0). It never imports higher layers.
// PR-01 registers the package layout only; the implementation lands in PR-10.
package snp
