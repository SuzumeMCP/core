package nodev0

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/nodes"
	"github.com/SuzumeMCP/server/internal/snp"
)

// snpErrorEnvelopeSchema compiles protocol.json wire_schemas.$defs.error_envelope
// from the embedded signed SNP v0.2.0 bundle, resolving the shared
// wire_schemas.$defs references.
func snpErrorEnvelopeSchema(t *testing.T) *snp.Schema {
	t.Helper()
	b, err := snp.VerifyEmbedded(snp.VerifyOptions{})
	if err != nil {
		t.Fatalf("embedded bundle: %v", err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b.ProtocolRaw, &top); err != nil {
		t.Fatalf("protocol.json: %v", err)
	}
	var ws struct {
		Defs map[string]json.RawMessage `json:"$defs"`
	}
	if err := json.Unmarshal(top["wire_schemas"], &ws); err != nil {
		t.Fatalf("wire_schemas: %v", err)
	}
	schema, err := snp.CompileSchemaWithDefs(ws.Defs["error_envelope"], ws.Defs)
	if err != nil {
		t.Fatalf("compile error_envelope schema: %v", err)
	}
	return schema
}

var (
	snpCodePattern = regexp.MustCompile(`^[A-Z]{3}[0-9]{3}$`)
	snpNamePattern = regexp.MustCompile(`^[A-Z0-9_]+$`)
)

// validateSNPEnvelope asserts that body is the SNP v0.2.0 §11 error envelope:
// top-level {"error":{...}} only (the flat Server format with top-level code,
// layer and http_status is a regression at the /node/v0 boundary), schema
// valid against protocol.json error_envelope, bare SNP code (no NP_ prefix),
// required code/name/retryable, and no Server extension fields layer /
// http_status inside the error object.
func validateSNPEnvelope(t *testing.T, schema *snp.Schema, body []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("error body is not JSON: %v: %s", err, body)
	}
	if err := schema.Validate(v); err != nil {
		t.Fatalf("error body violates protocol.json error_envelope: %v\n%s", err, body)
	}
	top, ok := v.(map[string]any)
	if !ok || len(top) != 1 {
		t.Fatalf("error body top level = %v, want only {\"error\":{...}}: %s", top, body)
	}
	obj, ok := top["error"].(map[string]any)
	if !ok {
		t.Fatalf("error member is not an object: %s", body)
	}
	for _, forbidden := range []string{"layer", "http_status"} {
		if _, present := obj[forbidden]; present {
			t.Errorf("SNP error object must not carry the Server extension %q: %s", forbidden, body)
		}
	}
	// Decode a second time without UseNumber so numeric members compare as
	// float64 for callers.
	var plain map[string]any
	if err := json.Unmarshal(body, &plain); err != nil {
		t.Fatalf("error body is not JSON: %v", err)
	}
	out, _ := plain["error"].(map[string]any)
	code, _ := out["code"].(string)
	if !snpCodePattern.MatchString(code) {
		t.Errorf("error.code = %q, want ^[A-Z]{3}[0-9]{3}$ (no NP_ prefix): %s", code, body)
	}
	name, _ := out["name"].(string)
	if !snpNamePattern.MatchString(name) {
		t.Errorf("error.name = %q, want ^[A-Z0-9_]+$: %s", name, body)
	}
	if _, ok := out["retryable"].(bool); !ok {
		t.Errorf("error.retryable missing or not bool: %s", body)
	}
	return out
}

// TestSNPErrorEnvelopeHTTPConformance checks real /node/v0 error responses
// against SPEC §11 and protocol.json error_envelope: envelope shape, bare
// codes, code-specific members (AUT204 server_time, TRN105 supported_versions)
// and the signed middleware 413.
func TestSNPErrorEnvelopeHTTPConformance(t *testing.T) {
	schema := snpErrorEnvelopeSchema(t)
	env := newTestEnv(t, nil)
	node := env.approvedNode("envelope")

	// 1. Unsigned signed-route request -> 401 AUT201 envelope (signed).
	req := env.newReq(http.MethodGet, "/node/v0/keys", nil)
	resp, body := env.do(req)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned GET /keys = %d %s, want 401", resp.StatusCode, body)
	}
	obj := validateSNPEnvelope(t, schema, body)
	if obj["code"] != "AUT201" || obj["name"] != "UNAUTHORIZED" || obj["retryable"] != false {
		t.Errorf("AUT201 envelope = %v", obj)
	}
	env.verifyResp(resp, body, req, nil)

	// 2. Clock skew -> 401 AUT204 envelope carrying error.server_time.
	pingBody := []byte(`{"nonce":"env-123"}`)
	req = env.newReq(http.MethodPost, "/node/v0/ping", pingBody)
	req.Header.Set("Content-Type", "application/json")
	if err := snp.SignRequest(req, pingBody, "sig1", node.keyID, node.priv, env.clock.Now().Add(120*time.Second), nonce(t)); err != nil {
		t.Fatal(err)
	}
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("clock skew ping = %d %s, want 401", resp.StatusCode, body)
	}
	obj = validateSNPEnvelope(t, schema, body)
	if obj["code"] != "AUT204" || obj["retryable"] != true || obj["server_time"] != env.clock.Now().Format(time.RFC3339) {
		t.Errorf("AUT204 envelope = %v", obj)
	}

	// 3. Unsupported Node-Protocol -> 426 TRN105 envelope carrying
	// error.supported_versions ["0.2"].
	req = env.newReq(http.MethodPost, "/node/v0/ping", pingBody)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Node-Protocol", "1.0")
	env.sign(req, pingBody, "sig1", node.keyID, node.priv, nonce(t))
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("Node-Protocol 1.0 ping = %d %s, want 426", resp.StatusCode, body)
	}
	obj = validateSNPEnvelope(t, schema, body)
	sv, _ := obj["supported_versions"].([]any)
	if obj["code"] != "TRN105" || len(sv) != 1 || sv[0] != "0.2" {
		t.Errorf("TRN105 envelope = %v, want supported_versions [0.2]", obj)
	}

	// 4. Pre-signature body limit (middleware 413) under /node/v0 answers the
	// §11 envelope too, signed by the server_key.
	big := bytes.Repeat([]byte("a"), int(PairBodyMaxBytes)+1)
	req = env.newReq(http.MethodPost, "/node/v0/pair", big)
	resp, body = env.do(req)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST /pair = %d %s, want 413", resp.StatusCode, body)
	}
	obj = validateSNPEnvelope(t, schema, body)
	if obj["code"] != "TRN103" || obj["name"] != "PAYLOAD_TOO_LARGE" {
		t.Errorf("TRN103 envelope = %v", obj)
	}
	if resp.Header.Get(snp.HeaderSignature) == "" {
		t.Errorf("middleware 413 envelope is unsigned")
	}
	env.verifyResp(resp, body, req, nil)

	// 5. E2EE blocked negotiation body: error is the bare SNP code string
	// "CRP301"/"CRP302" (no NP_ prefix), and the accompanying 501 error
	// response is the §11 envelope.
	reqEnv := newTestEnv(t, func(o *nodes.Options) { o.E2EEPolicy = snp.PolicyRequire })
	reqNode := reqEnv.approvedNode("envelope-e2ee")
	e2eeReq := reqEnv.newReq(http.MethodGet, "/node/v0/e2ee", nil)
	reqEnv.sign(e2eeReq, nil, "sig1", reqNode.keyID, reqNode.priv, nonce(t))
	e2eeResp, e2eeBody := reqEnv.do(e2eeReq)
	if e2eeResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /e2ee = %d %s, want 200", e2eeResp.StatusCode, e2eeBody)
	}
	var neg struct {
		Mode  string  `json:"mode"`
		Error *string `json:"error"`
	}
	if err := json.Unmarshal(e2eeBody, &neg); err != nil || neg.Mode != "blocked" || neg.Error == nil || *neg.Error != "CRP302" || strings.HasPrefix(*neg.Error, "NP_") {
		t.Fatalf("GET /e2ee body = %s, want mode blocked with error \"CRP302\" (no NP_ prefix)", e2eeBody)
	}
	req = reqEnv.newReq(http.MethodPost, "/node/v0/heartbeat", pingBody)
	req.Header.Set("Content-Type", "application/json")
	reqEnv.sign(req, pingBody, "sig1", reqNode.keyID, reqNode.priv, nonce(t))
	resp, body = reqEnv.do(req)
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("plaintext heartbeat while blocked = %d %s, want 501", resp.StatusCode, body)
	}
	obj = validateSNPEnvelope(t, schema, body)
	if obj["code"] != "CRP302" || obj["name"] != "E2EE_UNSUPPORTED" {
		t.Errorf("CRP302 envelope = %v", obj)
	}
}

// TestSNPErrorEnvelopeCodeSpecificMembers validates synthetic §11 envelopes
// (last_seq, server_time, supported_versions, location object, detail) against
// protocol.json error_envelope and checks the Server flat format is unchanged
// for non-SNP entries.
func TestSNPErrorEnvelopeCodeSpecificMembers(t *testing.T) {
	schema := snpErrorEnvelopeSchema(t)

	cases := []struct {
		name string
		err  *errors.Error
		want map[string]any
	}{
		{
			name: "JOB501 last_seq",
			err:  errors.New("NP_JOB501").WithDetail("gap").WithLastSeq(7),
			want: map[string]any{"code": "JOB501", "name": "SEQUENCE_GAP", "retryable": true, "last_seq": float64(7)},
		},
		{
			name: "TRN105 supported_versions",
			err:  errors.New("NP_TRN105").WithSupportedVersions("0.2"),
			want: map[string]any{"code": "TRN105", "name": "UNSUPPORTED_VERSION", "supported_versions": []any{"0.2"}},
		},
		{
			name: "AUT201 minimal required fields",
			err:  errors.New("NP_AUT201"),
			want: map[string]any{"code": "AUT201", "name": "UNAUTHORIZED", "retryable": false},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := errors.MarshalSNPEnvelope(tc.err)
			if err != nil {
				t.Fatal(err)
			}
			obj := validateSNPEnvelope(t, schema, body)
			for k, want := range tc.want {
				got := obj[k]
				if s, ok := want.([]any); ok {
					ga, _ := got.([]any)
					if len(ga) != len(s) || len(ga) == 0 || ga[0] != s[0] {
						t.Errorf("%s = %v, want %v", k, got, want)
					}
					continue
				}
				if got != want {
					t.Errorf("%s = %v, want %v", k, got, want)
				}
			}
		})
	}

	// The flat Server format of other entries is untouched (NP_ code, layer,
	// http_status kept).
	flat, err := json.Marshal(errors.New("SV_REQ102").WithDetail("bad field"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(flat, &m); err != nil {
		t.Fatal(err)
	}
	if m["code"] != "SV_REQ102" || m["layer"] == nil || m["http_status"] == nil {
		t.Errorf("flat Server error format changed: %s", flat)
	}
	if strings.Contains(string(flat), `"error"`) {
		t.Errorf("flat Server error must not be wrapped in an envelope: %s", flat)
	}
}
