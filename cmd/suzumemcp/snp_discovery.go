package main

import (
	"encoding/json"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/entry/discovery"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/snp"
)

// nodeDiscoverySnapshot maps the Node domain state (verified signed bundle,
// pairing mode, pending pairing cap, signed bundle pointer) and the configured
// limits to the SNP v0.2.0 §3 discovery fields served at
// GET /.well-known/suzume-node (wire_schemas.endpoints.discovery_response).
//
// Security-relevant fields (transports, sig_algs, e2ee_suites, disabled[],
// security_advisories[] and signed_bundle) are mirrored from the verified
// signed bundle in force, so the discovery document always matches the bundle
// a Node confirms it against (§3 "Signed discovery bundle & kill-switch
// verification").
func nodeDiscoverySnapshot(cfg *config.Config, svc *nodes.Service) discovery.NodeDiscoverySnapshot {
	if cfg == nil {
		cfg = config.Default()
	}
	var snap discovery.NodeDiscoverySnapshot
	if svc == nil {
		return snap
	}
	snap.ProtocolVersions = svc.SupportedProtocolVersions()
	if svc.PairingClosed() {
		snap.Pairing = discovery.PairingClosed
	} else {
		snap.Pairing = discovery.PairingApproval
	}
	ref := svc.SignedBundle()
	snap.SignedBundle = &ref

	// pre_signature_body_max_bytes is the max POST /pair body before
	// signature: the middleware caps /node/v0/pair at min(configured, 4096),
	// so a smaller configured pre-signature limit is advertised as-is.
	preSig := cfg.PreSignatureBodyMaxBytes
	if preSig <= 0 || preSig > discovery.DefaultPreSignatureBodyMaxBytes {
		preSig = discovery.DefaultPreSignatureBodyMaxBytes
	}
	lim := discovery.NodeDiscoveryLimits{
		JSONMaxBytes:             discovery.DefaultJSONMaxBytes,
		ContentMaxBytes:          cfg.Limits.ContentMaxBytes,
		ChunkMaxBytes:            cfg.Limits.ChunkMaxBytes,
		FrameMaxBytes:            discovery.DefaultFrameMaxBytes,
		PreSignatureBodyMaxBytes: preSig,
		PendingPairingMax:        svc.PendingPairingMax(),
		HeartbeatSec:             discovery.DefaultHeartbeatSec,
		PollWaitSec:              discovery.DefaultPollWaitSec,
		OfflineStopSec:           discovery.DefaultOfflineStopSec,
		LiveRateLimitPerSec:      discovery.DefaultLiveRateLimitPerSec,
	}
	// content storage has no total-quota kill switch on /node/v0 content, so
	// storage_max_bytes is not advertised (it is optional).
	if b := svc.Bundle(); b != nil {
		snap.Transports = append([]string(nil), b.Protocol.Transports...)
		snap.SigAlgs = append([]string(nil), b.Protocol.SigAlgs...)
		snap.E2EESuites = append([]string(nil), b.Protocol.E2EESuites...)
		snap.Disabled = append([]snp.DisabledEntry(nil), b.Protocol.Disabled...)
		snap.SecurityAdvisories = append([]json.RawMessage(nil), b.Protocol.SecurityAdvisories...)
		// The timing limits are the verified bundle's default_limits values,
		// the same source the heartbeat response settings use.
		dl := b.Protocol.DefaultLimits
		if v := dl["heartbeat_sec"]; v > 0 && v <= 3600 {
			lim.HeartbeatSec = int(v)
		}
		if v := dl["poll_wait_sec"]; v > 0 && v <= 3600 {
			lim.PollWaitSec = int(v)
		}
		if v := dl["offline_stop_sec"]; v > 0 && v <= 3600 {
			lim.OfflineStopSec = int(v)
		}
		if v := dl["live_rate_limit_per_sec"]; v > 0 && v <= 3600 {
			lim.LiveRateLimitPerSec = int(v)
		}
	}
	snap.Limits = lim
	return snap
}
