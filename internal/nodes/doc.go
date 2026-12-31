// Package nodes is the L2 domain for Node pairing, node_key rotation,
// heartbeat, manifest/operations approval, node_docs isolation, node groups,
// signs and node-originated requests.
//
// Dependencies: store, snp, crypto, authz (authz is an allow-listed
// same-layer import).
// PR-01 registers the package layout only; the implementation lands in
// PR-10 and PR-11.
package nodes
