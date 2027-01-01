package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestStructuredLimitsAndTTLsGolden pins the defaults and bounds owned by the
// config package to docs/structured/limits-and-ttls.json (PR-E6 docs golden).
// The structured file is generated from the specification docs by
// docs/structured/build_structured.py, which cannot run inside the repository
// (it needs the external after/ tree); this test keeps the implementation's
// documented defaults from drifting away from the committed golden.
func TestStructuredLimitsAndTTLsGolden(t *testing.T) {
	path := filepath.Join("..", "..", "docs", "structured", "limits-and-ttls.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read docs/structured/limits-and-ttls.json: %v", err)
	}
	var doc struct {
		HTTP struct {
			PreSignatureBodyMaxBytes int64 `json:"pre_signature_body_max_bytes"`
			MaxBodyBytes             int64 `json:"max_body_bytes"`
			ChunkMaxBytes            int64 `json:"chunk_max_bytes"`
			ContentMaxBytes          int64 `json:"content_max_bytes"`
			StorageMaxBytes          int64 `json:"storage_max_bytes"`
			EventsLongPollMaxSec     int64 `json:"events_long_poll_max_sec"`
			EventsLongPollConfigMax  int64 `json:"events_long_poll_config_max_sec"`
			DAVPropfindBodyMaxBytes  int64 `json:"dav_propfind_body_max_bytes"`
			DAVPropfindDepthInfinity int64 `json:"dav_propfind_depth_infinity"`
		} `json:"http_body_and_storage"`
		MetaLimitsExample struct {
			PreSignatureBodyMaxBytes int64 `json:"pre_signature_body_max_bytes"`
			MaxBodyBytes             int64 `json:"max_body_bytes"`
			ChunkMaxBytes            int64 `json:"chunk_max_bytes"`
			ContentMaxBytes          int64 `json:"content_max_bytes"`
			EventsLongPollMaxSec     int64 `json:"events_long_poll_max_sec"`
			StorageMaxBytes          int64 `json:"storage_max_bytes"`
		} `json:"meta_limits_example"`
		TTLS struct {
			OAuthAuthorizationCodeTTLSec int64   `json:"oauth_authorization_code_ttl_sec"`
			OAuth8DigitCodeTTLSec        int64   `json:"oauth_8digit_code_ttl_sec"`
			OAuthAccessTokenTTLSec       int64   `json:"oauth_access_token_ttl_sec"`
			ConsoleAccessTokenTTLSec     int64   `json:"console_access_token_ttl_sec"`
			ConsoleAccessTokenTTLRange   []int64 `json:"console_access_token_ttl_range_sec"`
			ConsoleSessionIdleTTLSec     int64   `json:"console_session_idle_ttl_sec"`
			ConsoleSessionMaxTTLSec      int64   `json:"console_session_max_ttl_sec"`
			ConsoleSessionMaxTTLCapSec   int64   `json:"console_session_max_ttl_cap_sec"`
			ConsoleReauthTTLSec          int64   `json:"console_reauth_ttl_sec"`
			ConsoleReauthTTLRange        []int64 `json:"console_reauth_ttl_range_sec"`
			OAuthDCRPendingTTLSec        int64   `json:"oauth_dcr_pending_ttl_sec"`
		} `json:"ttls_sec"`
		EightDigitCode struct {
			TTLSec int64 `json:"ttl_sec"`
		} `json:"eight_digit_code"`
		Reauth struct {
			TTLSec   int64   `json:"ttl_sec"`
			TTLRange []int64 `json:"ttl_range_sec"`
		} `json:"reauth"`
		LocalCLI struct {
			Socket string `json:"socket"`
		} `json:"local_cli"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse docs/structured/limits-and-ttls.json: %v", err)
	}

	checks := []struct {
		name string
		got  int64
		want int64
	}{
		{"http_body_and_storage.pre_signature_body_max_bytes", DefaultPreSignatureBodyMaxBytes, doc.HTTP.PreSignatureBodyMaxBytes},
		{"http_body_and_storage.chunk_max_bytes", DefaultChunkMaxBytes, doc.HTTP.ChunkMaxBytes},
		{"http_body_and_storage.content_max_bytes", DefaultContentMaxBytes, doc.HTTP.ContentMaxBytes},
		{"http_body_and_storage.storage_max_bytes", DefaultStorageMaxBytes, doc.HTTP.StorageMaxBytes},
		{"http_body_and_storage.events_long_poll_max_sec", DefaultEventsLongPollSec, doc.HTTP.EventsLongPollMaxSec},
		{"http_body_and_storage.events_long_poll_config_max_sec", MaxEventsLongPollSec, doc.HTTP.EventsLongPollConfigMax},
		{"ttls_sec.oauth_authorization_code_ttl_sec", DefaultOAuthAuthCodeTTLSec, doc.TTLS.OAuthAuthorizationCodeTTLSec},
		{"ttls_sec.oauth_8digit_code_ttl_sec", DefaultOAuthCodeTTLSec, doc.TTLS.OAuth8DigitCodeTTLSec},
		{"ttls_sec.oauth_access_token_ttl_sec", DefaultOAuthAccessTokenTTLSec, doc.TTLS.OAuthAccessTokenTTLSec},
		{"ttls_sec.console_access_token_ttl_sec", DefaultConsoleAccessTokenTTLSec, doc.TTLS.ConsoleAccessTokenTTLSec},
		{"ttls_sec.console_session_idle_ttl_sec", DefaultConsoleSessionIdleTTLSec, doc.TTLS.ConsoleSessionIdleTTLSec},
		{"ttls_sec.console_session_max_ttl_sec", DefaultConsoleSessionMaxTTLSec, doc.TTLS.ConsoleSessionMaxTTLSec},
		{"ttls_sec.console_session_max_ttl_cap_sec", MaxConsoleSessionMaxTTLSec, doc.TTLS.ConsoleSessionMaxTTLCapSec},
		{"ttls_sec.console_reauth_ttl_sec", DefaultConsoleReauthTTLSec, doc.TTLS.ConsoleReauthTTLSec},
		{"ttls_sec.oauth_dcr_pending_ttl_sec", DefaultOAuthDCRPendingTTLSec, doc.TTLS.OAuthDCRPendingTTLSec},
		{"eight_digit_code.ttl_sec", DefaultOAuthCodeTTLSec, doc.EightDigitCode.TTLSec},
		{"reauth.ttl_sec", DefaultConsoleReauthTTLSec, doc.Reauth.TTLSec},
		{"meta_limits_example.pre_signature_body_max_bytes", DefaultPreSignatureBodyMaxBytes, doc.MetaLimitsExample.PreSignatureBodyMaxBytes},
		{"meta_limits_example.chunk_max_bytes", DefaultChunkMaxBytes, doc.MetaLimitsExample.ChunkMaxBytes},
		{"meta_limits_example.content_max_bytes", DefaultContentMaxBytes, doc.MetaLimitsExample.ContentMaxBytes},
		{"meta_limits_example.events_long_poll_max_sec", DefaultEventsLongPollSec, doc.MetaLimitsExample.EventsLongPollMaxSec},
		{"meta_limits_example.storage_max_bytes", DefaultStorageMaxBytes, doc.MetaLimitsExample.StorageMaxBytes},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s: implementation = %d, docs golden = %d", c.name, c.got, c.want)
		}
	}

	// Bounds documented as [min, max] ranges.
	if want := []int64{MinConsoleAccessTokenTTLSec, MaxConsoleAccessTokenTTLSec}; !reflect.DeepEqual(doc.TTLS.ConsoleAccessTokenTTLRange, want) {
		t.Errorf("console_access_token_ttl_range_sec = %v, implementation bounds = %v", doc.TTLS.ConsoleAccessTokenTTLRange, want)
	}
	if want := []int64{MinConsoleReauthTTLSec, MaxConsoleReauthTTLSec}; !reflect.DeepEqual(doc.TTLS.ConsoleReauthTTLRange, want) {
		t.Errorf("console_reauth_ttl_range_sec = %v, implementation bounds = %v", doc.TTLS.ConsoleReauthTTLRange, want)
	}
	if want := []int64{MinConsoleReauthTTLSec, MaxConsoleReauthTTLSec}; !reflect.DeepEqual(doc.Reauth.TTLRange, want) {
		t.Errorf("reauth.ttl_range_sec = %v, implementation bounds = %v", doc.Reauth.TTLRange, want)
	}

	// The local Console socket path documented for suzumectl / consoleipc.
	if doc.LocalCLI.Socket != DefaultConsoleSocketPath {
		t.Errorf("local_cli.socket = %q, config.DefaultConsoleSocketPath = %q", doc.LocalCLI.Socket, DefaultConsoleSocketPath)
	}

	// The meta example limits agree with the general limit section they are
	// derived from.
	if doc.MetaLimitsExample.PreSignatureBodyMaxBytes != doc.HTTP.PreSignatureBodyMaxBytes ||
		doc.MetaLimitsExample.MaxBodyBytes != doc.HTTP.MaxBodyBytes ||
		doc.MetaLimitsExample.ChunkMaxBytes != doc.HTTP.ChunkMaxBytes ||
		doc.MetaLimitsExample.ContentMaxBytes != doc.HTTP.ContentMaxBytes ||
		doc.MetaLimitsExample.EventsLongPollMaxSec != doc.HTTP.EventsLongPollMaxSec ||
		doc.MetaLimitsExample.StorageMaxBytes != doc.HTTP.StorageMaxBytes {
		t.Errorf("meta_limits_example disagrees with http_body_and_storage: %+v vs %+v", doc.MetaLimitsExample, doc.HTTP)
	}
}
