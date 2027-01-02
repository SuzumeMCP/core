package nodes

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/SuzumeMCP/server/internal/snp"
	"github.com/SuzumeMCP/server/internal/store"
)

// bundleSnapshot returns the verified bundle currently in force (or nil
// before startup verification completes — callers must fail closed on nil).
func (s *Service) bundleSnapshot() *snp.Bundle {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bundle
}

// Bundle returns the verified signed SNP bundle in force.
func (s *Service) Bundle() *snp.Bundle { return s.bundleSnapshot() }

// SignedBundle returns the discovery signed_bundle pointer published at
// /.well-known/suzume-node (SNP v0.2.0 §3): the official release bundle
// reference (or the configured override).
func (s *Service) SignedBundle() snp.SignedBundle {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ref
}

// Disabled returns the verified kill-switch targets (disabled[]) mirrored to
// /.well-known/suzume-node (NodeDiscoveryHooks.Disabled) and stored in
// snp_kill_switch.
func (s *Service) Disabled() []string {
	b := s.bundleSnapshot()
	if b == nil {
		return []string{}
	}
	return b.DisabledTargets()
}

// OperationDisabled reports whether opName is disabled by the verified
// bundle's disabled[] kill switch.
func (s *Service) OperationDisabled(opName string) bool {
	b := s.bundleSnapshot()
	if b == nil {
		return true // fail closed: no verified bundle means nothing is allowed
	}
	return b.OperationDisabled(opName)
}

// pinnedKeys returns the pin list in force (configured list or embedded).
func (s *Service) pinnedKeys() []snp.PinnedKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.pins != nil {
		out := make([]snp.PinnedKey, len(s.pins))
		copy(out, s.pins)
		return out
	}
	return snp.EmbeddedPinnedKeys()
}

// revokedKeyIDs merges the append-only revoked_key_ids table with any extra
// configured revocations.
func (s *Service) revokedKeyIDs(ctx context.Context) []string {
	ids, err := s.st.RevokedKeyIDsList(ctx)
	if err != nil {
		ids = nil
	}
	s.mu.RLock()
	out := append([]string(nil), s.extraRevoked...)
	s.mu.RUnlock()
	for _, id := range ids {
		out = append(out, id)
	}
	return out
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func equalStringSets(a, b []string) bool {
	sa, sb := sortedCopy(a), sortedCopy(b)
	if len(sa) != len(sb) {
		return false
	}
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

// verifyAndApplyBundle verifies b (or the embedded bundle when b == nil) and
// applies it to the persisted state. It refuses a downgrade against the
// persisted snp_bundle_state version, syncs snp_kill_switch and
// snp_bundle_state, and sets the one-shot security_reload / protocol_reload
// notifications when the security-relevant facts changed.
func (s *Service) verifyAndApplyBundle(ctx context.Context, b *snp.Bundle, startup bool) error {
	if b == nil {
		verified, err := snp.VerifyEmbedded(snp.VerifyOptions{
			PinnedKeys:    s.pinnedKeys(),
			RevokedKeyIDs: s.revokedKeyIDs(ctx),
			Now:           s.now(),
		})
		if err != nil {
			return fmt.Errorf("nodes: embedded SNP bundle verification failed: %w", err)
		}
		b = verified
	}
	// Downgrade refusal against the persisted verified version.
	if persisted, err := s.st.SNPBundleStateGet(ctx); err == nil {
		if snp.CompareProtocol(b.Protocol.ProtocolMajor, b.Protocol.ProtocolMinor, b.Protocol.SpecPatch,
			persisted.ProtocolMajor, persisted.ProtocolMinor, persisted.SpecPatch) < 0 {
			return fmt.Errorf("nodes: refusing SNP bundle downgrade %s (verified %d.%d.%d is newer)",
				b.ProtocolVersionString(), persisted.ProtocolMajor, persisted.ProtocolMinor, persisted.SpecPatch)
		}
	} else if !store.IsKind(err, store.KindNotFound) {
		return fmt.Errorf("nodes: bundle state lookup failed")
	}
	oldBundle := s.bundleSnapshot()
	prevKill, kerr := s.st.SNPKillSwitchList(ctx)
	if kerr != nil {
		return fmt.Errorf("nodes: kill switch state lookup failed")
	}
	newTargets := b.DisabledTargets()
	securityChanged := !equalStringSets(prevKill, newTargets)
	if oldBundle != nil {
		oldAdvisories, _ := json.Marshal(oldBundle.Protocol.SecurityAdvisories)
		newAdvisories, _ := json.Marshal(b.Protocol.SecurityAdvisories)
		if string(oldAdvisories) != string(newAdvisories) {
			securityChanged = true
		}
	}
	protocolChanged := false
	if oldBundle != nil {
		protocolChanged = snp.CompareProtocol(b.Protocol.ProtocolMajor, b.Protocol.ProtocolMinor, b.Protocol.SpecPatch,
			oldBundle.Protocol.ProtocolMajor, oldBundle.Protocol.ProtocolMinor, oldBundle.Protocol.SpecPatch) != 0 ||
			!equalStringSets(b.Protocol.Transports, oldBundle.Protocol.Transports) ||
			!equalStringSets(b.Protocol.SigAlgs, oldBundle.Protocol.SigAlgs) ||
			!equalStringSets(b.Protocol.E2EESuites, oldBundle.Protocol.E2EESuites)
	} else if persisted, err := s.st.SNPBundleStateGet(ctx); err == nil {
		protocolChanged = snp.CompareProtocol(b.Protocol.ProtocolMajor, b.Protocol.ProtocolMinor, b.Protocol.SpecPatch,
			persisted.ProtocolMajor, persisted.ProtocolMinor, persisted.SpecPatch) != 0
	}

	now := s.now().Unix()
	if err := s.st.SNPSyncKillSwitch(ctx, newTargets, b.BundleSHA256, now); err != nil {
		return fmt.Errorf("nodes: kill switch sync failed")
	}
	pinIDs := make([]string, 0, len(s.pinnedKeys()))
	for _, p := range s.pinnedKeys() {
		pinIDs = append(pinIDs, p.KeyID)
	}
	// No staged next_server_key exists: server key rotation is not
	// implemented and the legacy snp_server_keys table is gone (H-01).
	nextID := ""
	if err := s.st.SNPBundleStatePut(ctx, store.SNPBundleState{
		SpecRelease: b.SpecRelease(), ProtocolMajor: b.Protocol.ProtocolMajor, ProtocolMinor: b.Protocol.ProtocolMinor,
		SpecPatch: b.Protocol.SpecPatch, BundleSHA256: b.BundleSHA256, VerifiedAt: now,
		PinnedKeyIDsJSON: store.MarshalStringListJSON(pinIDs), NextServerKeyID: nextID,
	}); err != nil {
		return fmt.Errorf("nodes: bundle state persist failed")
	}
	s.mu.Lock()
	s.bundle = b
	s.mu.Unlock()
	if !startup && (securityChanged || protocolChanged) {
		if err := s.st.NodesSetReloadFlags(ctx, securityChanged, protocolChanged); err != nil {
			return fmt.Errorf("nodes: set reload notifications failed")
		}
	}
	return nil
}

// ReloadSecurity re-fetches and verifies the signed bundle referenced by the
// discovery signed_bundle pointer (security_reload / security re-check).
// On any failure the previous verified bundle and kill switch stay in force
// (sticky kill switch) and an error is returned; a Node with no verified
// bundle stays fail-closed.
func (s *Service) ReloadSecurity(ctx context.Context) error {
	s.mu.RLock()
	ref := s.ref
	fetch := s.fetchFn
	s.mu.RUnlock()
	opts := snp.FetchOptions{
		PinnedKeys:    s.pinnedKeys(),
		RevokedKeyIDs: s.revokedKeyIDs(ctx),
		Now:           s.now(),
	}
	var (
		b   *snp.Bundle
		err error
	)
	if fetch != nil {
		b, err = fetch(ctx, ref, opts)
	} else {
		b, err = snp.FetchSignedBundle(ctx, ref, opts)
	}
	if err != nil {
		// Fail closed: keep the last verified disabled[] and report the error.
		return fmt.Errorf("nodes: signed bundle reload failed: %w", err)
	}
	if err := s.verifyAndApplyBundle(ctx, b, false); err != nil {
		return err
	}
	return nil
}
