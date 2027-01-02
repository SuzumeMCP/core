package errors

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSNPCodeStripsOnlyNPPrefix(t *testing.T) {
	cases := map[string]string{
		"NP_AUT201": "AUT201",
		"NP_CRP301": "CRP301",
		"NP_SYS803": "SYS803",
		"SV_REQ102": "SV_REQ102",
		"AUT201":    "AUT201",
		"":          "",
	}
	for in, want := range cases {
		if got := SNPCode(in); got != want {
			t.Errorf("SNPCode(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSNPEnvelopeShapeAndMembers(t *testing.T) {
	e := New("NP_AUT204").WithDetail("Signature created is 95s outside the ±60s window.").
		WithServerTime("2026-12-29T07:00:00Z").WithLocation("Signature-Input")
	env := SNPEnvelope(e)
	if env.Error.Code != "AUT204" || env.Error.Name != "CLOCK_SKEW" || !env.Error.Retryable {
		t.Fatalf("envelope error = %+v", env.Error)
	}
	if env.Error.ServerTime != "2026-12-29T07:00:00Z" || env.Error.Detail == "" {
		t.Errorf("optional members lost: %+v", env.Error)
	}
	if env.Error.Location == nil || env.Error.Location.Field != "Signature-Input" {
		t.Errorf("location = %+v, want object {field: Signature-Input}", env.Error.Location)
	}
	body, err := MarshalSNPEnvelope(e)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(body), "\n") {
		t.Errorf("envelope body lacks the trailing newline: %q", body)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	if len(m) != 1 {
		t.Errorf("envelope top level = %v, want only error", m)
	}
	obj, _ := m["error"].(map[string]any)
	for _, key := range []string{"code", "name", "retryable", "server_time", "detail"} {
		if _, ok := obj[key]; !ok {
			t.Errorf("envelope error missing %q: %s", key, body)
		}
	}
	for _, forbidden := range []string{"layer", "http_status"} {
		if _, ok := obj[forbidden]; ok {
			t.Errorf("SNP error object must not carry %q: %s", forbidden, body)
		}
	}
	// The flat Server error object of every other entry is unchanged.
	flat, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(flat), `"code":"NP_AUT204"`) || !strings.Contains(string(flat), `"http_status":401`) || !strings.Contains(string(flat), `"layer":"protocol"`) {
		t.Errorf("flat error JSON changed: %s", flat)
	}
}

func TestSNPEnvelopeOptionalMembers(t *testing.T) {
	// last_seq (JOB501) and supported_versions (TRN105).
	body, err := MarshalSNPEnvelope(New("NP_JOB501").WithLastSeq(4))
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Error struct {
			Code      string `json:"code"`
			Retryable bool   `json:"retryable"`
			LastSeq   *int64 `json:"last_seq"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != "JOB501" || !env.Error.Retryable || env.Error.LastSeq == nil || *env.Error.LastSeq != 4 {
		t.Errorf("JOB501 envelope = %s", body)
	}
	body, err = MarshalSNPEnvelope(New("NP_TRN105").WithSupportedVersions("0.2"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"supported_versions":["0.2"]`) {
		t.Errorf("TRN105 envelope = %s", body)
	}
	// A nil error still yields a valid envelope (SYS803).
	body, err = MarshalSNPEnvelope(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"code":"SYS803"`) || !strings.Contains(string(body), `"name":"INTERNAL_ERROR"`) {
		t.Errorf("nil envelope = %s", body)
	}
	// No supported_versions key when unset.
	if strings.Contains(string(body), "supported_versions") {
		t.Errorf("unexpected supported_versions: %s", body)
	}
}
