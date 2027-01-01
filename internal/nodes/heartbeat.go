package nodes

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// HeartbeatRequest is the POST /node/v0/heartbeat body (all fields except
// stopped are optional).
type HeartbeatRequest struct {
	Stopped      bool
	ManifestHash string
	RunningJobs  []string
	Software     string
	Platform     string
	Elevated     *bool
	Features     json.RawMessage
	Limits       json.RawMessage
	Targets      json.RawMessage
	Metrics      json.RawMessage
}

// HeartbeatSettings is the heartbeat response settings object.
type HeartbeatSettings struct {
	HeartbeatSec   int `json:"heartbeat_sec"`
	PollWaitSec    int `json:"poll_wait_sec"`
	OfflineStopSec int `json:"offline_stop_sec"`
}

// HeartbeatResponse is the POST /node/v0/heartbeat response body.
type HeartbeatResponse struct {
	Stopped          bool              `json:"stopped"`
	ManifestRequired bool              `json:"manifest_required"`
	ServerTime       string            `json:"server_time"`
	E2EERecheck      bool              `json:"e2ee_recheck"`
	SecurityReload   bool              `json:"security_reload"`
	ProtocolReload   bool              `json:"protocol_reload"`
	Settings         HeartbeatSettings `json:"settings"`
}

// Heartbeat records liveness and optional Node state, and reports the
// one-shot security_reload / protocol_reload notifications set when the
// verified signed bundle or advertised protocol facts changed.
func (s *Service) Heartbeat(ctx context.Context, nodeID string, req HeartbeatRequest) (*HeartbeatResponse, *errors.Error) {
	if e := validPairText("software", strings.TrimSpace(req.Software), 128, false); e != nil {
		return nil, e
	}
	if e := validPairText("platform", strings.TrimSpace(req.Platform), 64, false); e != nil {
		return nil, e
	}
	if e := validPairText("manifest_hash", strings.TrimSpace(req.ManifestHash), 128, false); e != nil {
		return nil, e
	}
	compact := func(raw json.RawMessage) (string, *errors.Error) {
		if len(raw) == 0 {
			return "", nil
		}
		if len(raw) > 64*1024 {
			return "", npErr("NP_TRN101", "heartbeat object is too large")
		}
		var v map[string]any
		if err := json.Unmarshal(raw, &v); err != nil {
			return "", npErr("NP_TRN101", "heartbeat features/limits must be JSON objects")
		}
		b, err := json.Marshal(v)
		if err != nil {
			return "", npErr("NP_TRN101", "heartbeat object is invalid")
		}
		return string(b), nil
	}
	featuresJSON, e := compact(req.Features)
	if e != nil {
		return nil, e
	}
	limitsJSON, e := compact(req.Limits)
	if e != nil {
		return nil, e
	}
	now := s.now()
	securityReload, protocolReload, err := s.st.NodeHeartbeat(ctx, store.NodeHeartbeatParams{
		NodeID: nodeID, Now: now.Unix(), Platform: strings.TrimSpace(req.Platform), SoftwareJSON: softwareJSONOf(req.Software),
		FeaturesJSON: featuresJSON, LimitsJSON: limitsJSON, ManifestHash: strings.TrimSpace(req.ManifestHash),
		ClearSecurity: true, ClearProtocol: true,
	})
	if err != nil {
		if store.IsKind(err, store.KindNotFound) {
			return nil, npErr("NP_AUT201", "node is not available")
		}
		return nil, npErr("NP_SYS803", "heartbeat update failed")
	}
	manifestRequired := true
	if has, herr := s.st.NodeManifestExists(ctx, nodeID); herr == nil {
		manifestRequired = !has
	}
	settings := HeartbeatSettings{HeartbeatSec: DefaultHeartbeatSec, PollWaitSec: DefaultPollWaitSec, OfflineStopSec: DefaultOfflineStopSec}
	if b := s.bundleSnapshot(); b != nil {
		if v := b.Protocol.DefaultLimits["heartbeat_sec"]; v > 0 && v <= 3600 {
			settings.HeartbeatSec = int(v)
		}
		if v := b.Protocol.DefaultLimits["poll_wait_sec"]; v > 0 && v <= 3600 {
			settings.PollWaitSec = int(v)
		}
		if v := b.Protocol.DefaultLimits["offline_stop_sec"]; v > 0 && v <= 3600 {
			settings.OfflineStopSec = int(v)
		}
	}
	s.mu.Lock()
	e2eeRecheck := s.e2eeRecheck
	s.e2eeRecheck = false
	s.mu.Unlock()
	return &HeartbeatResponse{
		Stopped:          req.Stopped,
		ManifestRequired: manifestRequired,
		ServerTime:       now.UTC().Format(time.RFC3339),
		E2EERecheck:      e2eeRecheck,
		SecurityReload:   securityReload,
		ProtocolReload:   protocolReload,
		Settings:         settings,
	}, nil
}

func softwareJSONOf(software string) string {
	software = strings.TrimSpace(software)
	if software == "" {
		return ""
	}
	b, err := json.Marshal(map[string]string{"software": software})
	if err != nil {
		return ""
	}
	return string(b)
}
