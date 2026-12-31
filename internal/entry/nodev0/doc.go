// Package nodev0 is the L4 entry package for /node/v0/* (SNP v0.2.0): pairing,
// keys, e2ee, ping, heartbeat, manifest, jobs, requests and events, with SNP
// signature verification, body limits and E2EE applied.
//
// Allowed internal imports: L0, core, httpapi, internal/snp, internal/nodes,
// internal/jobs.
// PR-01 registers the package layout only; the implementation lands in
// PR-10 to PR-12.
package nodev0
