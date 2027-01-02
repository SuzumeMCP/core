package snp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestJCSKnownValues(t *testing.T) {
	in := []byte(`{ "b": 1, "a": [true, null, "x"], "c": {"z": 0, "y": -0.0} }`)
	got, err := JCSFromJSON(in)
	if err != nil {
		t.Fatalf("JCSFromJSON: %v", err)
	}
	want := `{"a":[true,null,"x"],"b":1,"c":{"y":0,"z":0}}`
	if string(got) != want {
		t.Errorf("JCS = %s, want %s", got, want)
	}
	// Strings: only quote, backslash and control characters are escaped.
	got, err = JCS(map[string]any{"k": "a\"b\\c\n\t\u0001é"})
	if err != nil {
		t.Fatal(err)
	}
	want = `{"k":"a\"b\\c\n\t\u0001é"}`
	if string(got) != want {
		t.Errorf("JCS string escaping = %s, want %s", got, want)
	}
	// Numbers: ECMAScript Number::toString shape.
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"1e21", "1e+21"},
		{"1e20", "100000000000000000000"},
		{"0.000001", "0.000001"},
		{"0.0000001", "1e-7"},
		{"1.5e1", "15"},
	} {
		got, err := JCSFromJSON([]byte(tc.in))
		if err != nil {
			t.Fatalf("JCS(%s): %v", tc.in, err)
		}
		if string(got) != tc.want {
			t.Errorf("JCS(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
	if _, err := JCSFromJSON([]byte("{bad")); !errors.Is(err, ErrJCS) {
		t.Errorf("malformed JSON error = %v, want ErrJCS", err)
	}
	if _, err := JCSFromJSON([]byte("1 2")); !errors.Is(err, ErrJCS) {
		t.Errorf("trailing data error = %v, want ErrJCS", err)
	}
}

func TestJCSStringLineSeparatorsRaw(t *testing.T) {
	// RFC 8785 §3.2.2.2 (ECMAScript JSON.stringify) escapes only U+0000..U+001F,
	// U+0022 and U+005C: U+2028 and U+2029 stay as raw UTF-8, matching the
	// node-windows implementation so manifest/operation hashes agree.
	s := "a\u2028b\u2029c"
	got, err := JCS(map[string]any{"k": s})
	if err != nil {
		t.Fatalf("JCS: %v", err)
	}
	want := "{\"k\":\"a\u2028b\u2029c\"}"
	if string(got) != want {
		t.Errorf("JCS string = %q, want %q", got, want)
	}
	if bytes.Contains(got, []byte(`\u2028`)) || bytes.Contains(got, []byte(`\u2029`)) {
		t.Errorf("JCS escaped U+2028/U+2029: %q", got)
	}
	if bytes.Contains(got, []byte(`\u202`)) {
		t.Errorf("JCS output contains a \\u202 escape: %q", got)
	}
	// JSON input written with escape sequences canonicalizes to raw UTF-8.
	got, err = JCSFromJSON([]byte(`{"k":"a\u2028b\u2029c"}`))
	if err != nil {
		t.Fatalf("JCSFromJSON: %v", err)
	}
	if string(got) != want {
		t.Errorf("JCSFromJSON = %q, want %q", got, want)
	}
	// Members are ordered by UTF-16 code units: U+2028 sorts before U+2029
	// and after U+007F.
	got, err = JCS(map[string]any{"\u2029": 2, "\u2028": 1, "\u007f": 0})
	if err != nil {
		t.Fatal(err)
	}
	wantOrder := "{\"\u007f\":0,\"\u2028\":1,\"\u2029\":2}"
	if string(got) != wantOrder {
		t.Errorf("JCS ordering = %q, want %q", got, wantOrder)
	}
}

func TestDigestAndContentDigest(t *testing.T) {
	if got := ContentDigestSHA256(nil); got != EmptyBodyContentDigest {
		t.Errorf("empty digest = %s, want %s", got, EmptyBodyContentDigest)
	}
	body := []byte(`{"nonce":"abc"}`)
	h := ContentDigestSHA256(body)
	if !strings.HasPrefix(h, "sha-256=:") || !strings.HasSuffix(h, ":") {
		t.Fatalf("digest format = %s", h)
	}
	if e := VerifyContentDigest(h, body); e != nil {
		t.Errorf("VerifyContentDigest valid failed: %v", e)
	}
	// Other algorithm members are ignored when sha-256 is present and valid.
	if e := VerifyContentDigest("md5=:YWJj:, "+h, body); e != nil {
		t.Errorf("VerifyContentDigest with extra alg failed: %v", e)
	}
	// Missing, malformed, mismatched, duplicate.
	for name, tc := range map[string]struct {
		header string
		body   []byte
	}{
		"missing":   {"", body},
		"malformed": {"sha-256=abc", body},
		"badbase64": {"sha-256=:!!!:", body},
		"mismatch":  {h, []byte("other")},
		"duplicate": {h + ", " + h, body},
		"nosha256":  {"md5=:YWJj:", body},
		"wrongsize": {"sha-256=:YWJj:", body},
		"trailing":  {h + ",", body},
	} {
		e := VerifyContentDigest(tc.header, tc.body)
		if e == nil || e.Code != "NP_AUT202" {
			t.Errorf("%s: error = %v, want NP_AUT202", name, e)
		}
	}
}

// reSignBundle builds a modified bundle signed by key: modifications are
// applied to the file map and/or protocol doc, SHA256SUMS.txt is regenerated
// and signed with key.
func reSignBundle(t *testing.T, key ed25519.PrivateKey, mutate func(files map[string][]byte, proto map[string]any)) BundleFiles {
	t.Helper()
	base, err := EmbeddedFiles()
	if err != nil {
		t.Fatalf("EmbeddedFiles: %v", err)
	}
	files := map[string][]byte{}
	for k, v := range base.Files {
		files[k] = append([]byte(nil), v...)
	}
	var proto map[string]any
	if err := json.Unmarshal(files[fileProtocol], &proto); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(files, proto)
	}
	if b, err := json.Marshal(proto); err == nil {
		// Only overwrite protocol.json when mutation changed it or the test
		// asked for canonical re-encoding.
		if mutate != nil {
			files[fileProtocol] = b
		}
	}
	// Regenerate SHA256SUMS.txt for the 9 checksummed names in the original
	// order.
	names := []string{fileSpec, fileSpecJA, fileProtocol, fileOperations, fileErrors, fileLicense, fileNotice, filePublicKeySum, filePinnedPEM}
	var sb strings.Builder
	for _, n := range names {
		sum := sha256.Sum256(files[n])
		sb.WriteString(hex.EncodeToString(sum[:]) + "  " + n + "\n")
	}
	sums := []byte(sb.String())
	sig := ed25519.Sign(key, sums)
	return BundleFiles{Files: files, SHA256SUMS: sums, SHA256SUMSsig: sig}
}

func signedByTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, PinnedKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, PinnedKey{KeyID: "test-key-1", Alg: ed25519Alg, Role: KeyRoleActive, PublicKey: pub}
}

func TestVerifyEmbeddedBundle(t *testing.T) {
	b, err := VerifyEmbedded(VerifyOptions{})
	if err != nil {
		t.Fatalf("VerifyEmbedded: %v", err)
	}
	if b.Protocol.ProtocolMajor != 0 || b.Protocol.ProtocolMinor != 2 || b.Protocol.SpecPatch != 0 {
		t.Errorf("version = %d.%d.%d, want 0.2.0", b.Protocol.ProtocolMajor, b.Protocol.ProtocolMinor, b.Protocol.SpecPatch)
	}
	if b.SignedByKeyID != EmbeddedReleaseKeyID {
		t.Errorf("signed by %s, want %s", b.SignedByKeyID, EmbeddedReleaseKeyID)
	}
	if b.BundleSHA256 != ReleaseProtocolSHA256 {
		t.Errorf("bundle sha = %s, want %s", b.BundleSHA256, ReleaseProtocolSHA256)
	}
	if b.Protocol.ReleaseStatus != "official" {
		t.Errorf("release_status = %s", b.Protocol.ReleaseStatus)
	}
	if len(b.Protocol.Disabled) != 0 || len(b.DisabledTargets()) != 0 {
		t.Errorf("embedded disabled = %v, want empty", b.Protocol.Disabled)
	}
	if len(b.OperationsRaw) == 0 || len(b.ErrorsRaw) == 0 || len(b.Spec) == 0 {
		t.Errorf("operations/errors/SPEC not populated")
	}
	if b.OperationsRaw == nil || !json.Valid(b.OperationsRaw) {
		t.Errorf("operations.json invalid")
	}
	if b.SpecRelease() != "v0.2.0" || b.ProtocolVersionString() != "0.2.0" {
		t.Errorf("release/version = %s / %s", b.SpecRelease(), b.ProtocolVersionString())
	}
	ref := OfficialSignedBundleRef()
	if ref.KeyID != EmbeddedReleaseKeyID || ref.SHA256 != ReleaseProtocolSHA256 {
		t.Errorf("ref = %+v", ref)
	}
	if !strings.HasSuffix(ref.URL, "/v0.2.0/protocol.json") || !strings.HasSuffix(ref.SigURL, "/v0.2.0/protocol.json.sig") {
		t.Errorf("ref URLs = %s / %s", ref.URL, ref.SigURL)
	}
	// The embedded protocol.json sha256 equals the signed ref digest.
	sum := sha256.Sum256(b.ProtocolRaw)
	if "sha256:"+hex.EncodeToString(sum[:]) != ref.SHA256 {
		t.Errorf("embedded protocol digest does not match ref.SHA256")
	}
}

func TestBundleRejectsTampering(t *testing.T) {
	base, err := EmbeddedFiles()
	if err != nil {
		t.Fatal(err)
	}
	clone := func() BundleFiles {
		f := map[string][]byte{}
		for k, v := range base.Files {
			f[k] = append([]byte(nil), v...)
		}
		return BundleFiles{Files: f, SHA256SUMS: append([]byte(nil), base.SHA256SUMS...), SHA256SUMSsig: append([]byte(nil), base.SHA256SUMSsig...)}
	}
	// Tampered .sig.
	bad := clone()
	bad.SHA256SUMSsig[0] ^= 0x01
	if _, err := VerifyBundle(bad, VerifyOptions{}); !errors.Is(err, ErrBundleSignature) {
		t.Errorf("tampered sig error = %v, want ErrBundleSignature", err)
	}
	// Truncated .sig.
	bad = clone()
	bad.SHA256SUMSsig = bad.SHA256SUMSsig[:10]
	if _, err := VerifyBundle(bad, VerifyOptions{}); !errors.Is(err, ErrBundleSignature) {
		t.Errorf("short sig error = %v, want ErrBundleSignature", err)
	}
	// Tampered protocol.json (checksum stage with the original signed sums).
	bad = clone()
	bad.Files[fileProtocol] = append(bad.Files[fileProtocol], ' ')
	if _, err := VerifyBundle(bad, VerifyOptions{}); !errors.Is(err, ErrBundleChecksum) {
		t.Errorf("tampered protocol.json error = %v, want ErrBundleChecksum", err)
	}
	// Missing checksummed file.
	bad = clone()
	delete(bad.Files, fileErrors)
	if _, err := VerifyBundle(bad, VerifyOptions{}); !errors.Is(err, ErrBundleChecksum) {
		t.Errorf("missing file error = %v, want ErrBundleChecksum", err)
	}
	// Signed but invalid SHA256SUMS.txt: re-sign with a test key, change a
	// checksum line (or drop it).
	_, priv, pin := signedByTestKey(t)
	bad = reSignBundle(t, priv, nil)
	bad.Files[fileErrors] = append(bad.Files[fileErrors], ' ')
	if _, err := VerifyBundle(bad, VerifyOptions{PinnedKeys: []PinnedKey{pin}}); !errors.Is(err, ErrBundleChecksum) {
		t.Errorf("bad checksum line error = %v, want ErrBundleChecksum", err)
	}
	bad = reSignBundle(t, priv, nil)
	bad.SHA256SUMS = []byte(strings.Replace(string(bad.SHA256SUMS), fileLicense+"\n", "", 1))
	bad.SHA256SUMSsig = ed25519.Sign(priv, bad.SHA256SUMS)
	if _, err := VerifyBundle(bad, VerifyOptions{PinnedKeys: []PinnedKey{pin}}); !errors.Is(err, ErrBundleChecksum) {
		t.Errorf("SHA256SUMS missing a file error = %v, want ErrBundleChecksum", err)
	}
	// Malformed SHA256SUMS line and path traversal name.
	bad = reSignBundle(t, priv, nil)
	bad.SHA256SUMS = append(bad.SHA256SUMS, []byte("not-a-checksum-line\n")...)
	bad.SHA256SUMSsig = ed25519.Sign(priv, bad.SHA256SUMS)
	if _, err := VerifyBundle(bad, VerifyOptions{PinnedKeys: []PinnedKey{pin}}); !errors.Is(err, ErrBundleChecksum) {
		t.Errorf("malformed SHA256SUMS error = %v, want ErrBundleChecksum", err)
	}
	bad = reSignBundle(t, priv, nil)
	bad.SHA256SUMS = append(bad.SHA256SUMS, []byte(strings.Repeat("0", 64)+"  ../escape\n")...)
	bad.SHA256SUMSsig = ed25519.Sign(priv, bad.SHA256SUMS)
	if _, err := VerifyBundle(bad, VerifyOptions{PinnedKeys: []PinnedKey{pin}}); !errors.Is(err, ErrBundleChecksum) {
		t.Errorf("traversal name error = %v, want ErrBundleChecksum", err)
	}
	// Wrong key: signed by a test key but only the official pin is trusted.
	good := reSignBundle(t, priv, nil)
	if _, err := VerifyBundle(good, VerifyOptions{}); !errors.Is(err, ErrBundleSignature) {
		t.Errorf("unpinned signer error = %v, want ErrBundleSignature", err)
	}
	// The test-signed bundle verifies when its key is pinned.
	if _, err := VerifyBundle(good, VerifyOptions{PinnedKeys: []PinnedKey{pin}}); err != nil {
		t.Errorf("pinned test signer rejected: %v", err)
	}
}

func TestBundleVersionAcceptance(t *testing.T) {
	_, priv, pin := signedByTestKey(t)
	mk := func(major, minor, patch int, status string) BundleFiles {
		return reSignBundle(t, priv, func(_ map[string][]byte, proto map[string]any) {
			proto["protocol_major"] = major
			proto["protocol_minor"] = minor
			proto["spec_patch"] = patch
			proto["release_status"] = status
		})
	}
	for _, tc := range []struct {
		major, minor int
		ok           bool
	}{
		{0, 1, false}, // 0.1 rejected
		{0, 2, true},  // 0.2 accepted
		{0, 3, true},  // 0.3 accepted
		{0, 9, true},
		{1, 0, false}, // new major never auto-jumped
		{2, 0, false},
	} {
		_, err := VerifyBundle(mk(tc.major, tc.minor, 0, "official"), VerifyOptions{PinnedKeys: []PinnedKey{pin}})
		if tc.ok && err != nil {
			t.Errorf("protocol %d.%d rejected: %v", tc.major, tc.minor, err)
		}
		if !tc.ok && !errors.Is(err, ErrBundleProtocol) {
			t.Errorf("protocol %d.%d error = %v, want ErrBundleProtocol", tc.major, tc.minor, err)
		}
	}
	if ProtocolAllowed(0, 1) || !ProtocolAllowed(0, 2) || !ProtocolAllowed(0, 3) || ProtocolAllowed(1, 2) {
		t.Errorf("ProtocolAllowed table mismatch")
	}
	// Draft/pre-release bundles are not accepted as official.
	for _, st := range []string{"draft", "pre-release", ""} {
		if _, err := VerifyBundle(mk(0, 2, 0, st), VerifyOptions{PinnedKeys: []PinnedKey{pin}}); !errors.Is(err, ErrBundleProtocol) {
			t.Errorf("release_status %q error = %v, want ErrBundleProtocol", st, err)
		}
	}
}

func TestBundleRevokedKeysAndRecoveryPin(t *testing.T) {
	// The embedded official key revoked by revoked_key_ids[] -> rejected.
	if _, err := VerifyEmbedded(VerifyOptions{RevokedKeyIDs: []string{EmbeddedReleaseKeyID}}); !errors.Is(err, ErrBundleRevoked) {
		t.Errorf("revoked embedded key error = %v, want ErrBundleRevoked", err)
	}
	// Active + recovery pins: a bundle signed by the recovery key verifies,
	// and is rejected once that recovery key is revoked.
	_, privActive, pinActive := signedByTestKey(t)
	_, privRecovery, pinRecovery := signedByTestKey(t)
	pinRecovery.KeyID = "test-key-recovery"
	pinRecovery.Role = KeyRoleRecovery
	pins := []PinnedKey{pinActive, pinRecovery}
	byRecovery := reSignBundle(t, privRecovery, nil)
	b, err := VerifyBundle(byRecovery, VerifyOptions{PinnedKeys: pins})
	if err != nil {
		t.Fatalf("recovery-signed bundle rejected: %v", err)
	}
	if b.SignedByKeyID != pinRecovery.KeyID {
		t.Errorf("signed by %s, want %s", b.SignedByKeyID, pinRecovery.KeyID)
	}
	if _, err := VerifyBundle(byRecovery, VerifyOptions{PinnedKeys: pins, RevokedKeyIDs: []string{pinRecovery.KeyID}}); !errors.Is(err, ErrBundleRevoked) {
		t.Errorf("revoked recovery key error = %v, want ErrBundleRevoked", err)
	}
	// Revoking the active key leaves the recovery key usable.
	byActive := reSignBundle(t, privActive, nil)
	if _, err := VerifyBundle(byActive, VerifyOptions{PinnedKeys: pins, RevokedKeyIDs: []string{pinActive.KeyID}}); !errors.Is(err, ErrBundleRevoked) {
		t.Errorf("revoked active key error = %v, want ErrBundleRevoked", err)
	}
	// The official bundle still verifies with active + recovery pins (the
	// pinned keys list is active + recovery/next).
	if _, err := VerifyBundle(mustEmbedded(t), VerifyOptions{PinnedKeys: append(EmbeddedPinnedKeys(), pinRecovery)}); err != nil {
		t.Errorf("official bundle with recovery pin failed: %v", err)
	}
}

func mustEmbedded(t *testing.T) BundleFiles {
	t.Helper()
	bf, err := EmbeddedFiles()
	if err != nil {
		t.Fatal(err)
	}
	return bf
}

func TestBundleDisabledKillSwitch(t *testing.T) {
	_, priv, pin := signedByTestKey(t)
	bf := reSignBundle(t, priv, func(_ map[string][]byte, proto map[string]any) {
		proto["disabled"] = []any{
			map[string]any{"kind": "operation", "target": "std.fs.*", "reason": "test"},
			map[string]any{"kind": "e2ee_suite", "target": E2EESuite, "reason": "test"},
			map[string]any{"kind": "sig_alg", "target": SignatureAlgP256SHA256},
			map[string]any{"kind": "transport", "target": "h3"},
			map[string]any{"kind": "experimental_feature", "target": "dev.foo.bar"},
		}
	})
	b, err := VerifyBundle(bf, VerifyOptions{PinnedKeys: []PinnedKey{pin}})
	if err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}
	if !b.OperationDisabled("std.fs.read") || !b.OperationDisabled("std.fs.stat") || b.OperationDisabled("std.shell.exec") {
		t.Errorf("operation disabled matching wrong")
	}
	if !b.E2EESuiteDisabled(E2EESuite) || !b.SigAlgDisabled(SignatureAlgP256SHA256) || !b.TransportDisabled("h3") || !b.FeatureDisabled("dev.foo.bar") {
		t.Errorf("disabled kinds not applied")
	}
	if b.TransportDisabled("h2") || b.OperationDisabled("std.fs") {
		t.Errorf("unexpected disabled match")
	}
	want := []string{"std.fs.*", E2EESuite, SignatureAlgP256SHA256, "h3", "dev.foo.bar"}
	got := b.DisabledTargets()
	if len(got) != len(want) {
		t.Fatalf("DisabledTargets = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("DisabledTargets[%d] = %s, want %s", i, got[i], want[i])
		}
	}
	// An unknown disabled kind is rejected.
	bad := reSignBundle(t, priv, func(_ map[string][]byte, proto map[string]any) {
		proto["disabled"] = []any{map[string]any{"kind": "bogus", "target": "x"}}
	})
	if _, err := VerifyBundle(bad, VerifyOptions{PinnedKeys: []PinnedKey{pin}}); !errors.Is(err, ErrBundleProtocol) {
		t.Errorf("unknown disabled kind error = %v, want ErrBundleProtocol", err)
	}
}

func TestFetchSignedBundle(t *testing.T) {
	bf := mustEmbedded(t)
	protocolBytes := bf.Files[fileProtocol]
	// NOTE: the embedded SHA256SUMS.txt.sig signs SHA256SUMS.txt, not
	// protocol.json. The release also ships protocol.json.sig; for these tests
	// a fresh test key (pinned through FetchOptions) signs protocol.json.
	_, priv, pin := signedByTestKey(t)
	testSig := ed25519.Sign(priv, protocolBytes)
	sum := sha256.Sum256(protocolBytes)
	goodRef := SignedBundle{
		URL:    "",
		SHA256: "sha256:" + hex.EncodeToString(sum[:]),
		SigURL: "",
		KeyID:  pin.KeyID,
	}
	opts := FetchOptions{PinnedKeys: []PinnedKey{pin}}

	var mux http.ServeMux
	var srv *httptest.Server
	mux.HandleFunc("/protocol.json", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(protocolBytes) })
	mux.HandleFunc("/protocol.json.sig", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(testSig) })
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/protocol.json", http.StatusFound) })
	mux.HandleFunc("/redir-sig", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/protocol.json.sig", http.StatusFound)
	})
	mux.HandleFunc("/loop3", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop2", http.StatusFound) })
	mux.HandleFunc("/loop2", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop1", http.StatusFound) })
	mux.HandleFunc("/loop1", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/redir", http.StatusFound) })
	mux.HandleFunc("/to-external", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/protocol.json", http.StatusFound)
	})
	mux.HandleFunc("/huge", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("a"), 5000)) })
	srv = httptest.NewServer(&mux)
	defer srv.Close()
	ref := goodRef
	ref.URL = srv.URL + "/protocol.json"
	ref.SigURL = srv.URL + "/protocol.json.sig"

	// Success over loopback http.
	b, err := FetchSignedBundle(context.Background(), ref, opts)
	if err != nil {
		t.Fatalf("FetchSignedBundle: %v", err)
	}
	if b.Protocol.ProtocolMinor != 2 || b.SignedByKeyID != pin.KeyID || b.BundleSHA256 != goodRef.SHA256 {
		t.Errorf("fetched bundle = %+v", b)
	}
	// Redirects within loopback are followed (up to 3 hops).
	refRedir := ref
	refRedir.URL = srv.URL + "/loop1"
	refRedir.SigURL = srv.URL + "/redir-sig"
	if _, err := FetchSignedBundle(context.Background(), refRedir, opts); err != nil {
		t.Errorf("loopback redirect rejected: %v", err)
	}
	// Too many redirects (4 hops) are rejected.
	refLoop := ref
	refLoop.URL = srv.URL + "/loop3"
	if _, err := FetchSignedBundle(context.Background(), refLoop, opts); !errors.Is(err, ErrBundleURL) {
		t.Errorf("too many redirects error = %v, want ErrBundleURL", err)
	}
	// Redirect to a non-HTTPS non-loopback host is rejected.
	refExt := ref
	refExt.URL = srv.URL + "/to-external"
	if _, err := FetchSignedBundle(context.Background(), refExt, opts); !errors.Is(err, ErrBundleURL) {
		t.Errorf("external redirect error = %v, want ErrBundleURL", err)
	}
	// Plain http to a non-loopback host is rejected before any request.
	refHTTP := goodRef
	refHTTP.URL = "http://example.com/protocol.json"
	refHTTP.SigURL = "http://example.com/protocol.json.sig"
	if _, err := FetchSignedBundle(context.Background(), refHTTP, opts); !errors.Is(err, ErrBundleURL) {
		t.Errorf("non-loopback http error = %v, want ErrBundleURL", err)
	}
	// https to loopback with a file scheme sig URL is rejected.
	refBad := goodRef
	refBad.URL = srv.URL + "/protocol.json"
	refBad.SigURL = "file:///etc/passwd"
	if _, err := FetchSignedBundle(context.Background(), refBad, opts); !errors.Is(err, ErrBundleURL) {
		t.Errorf("file scheme error = %v, want ErrBundleURL", err)
	}
	// Digest mismatch.
	refDig := ref
	refDig.SHA256 = "sha256:" + strings.Repeat("0", 64)
	if _, err := FetchSignedBundle(context.Background(), refDig, opts); !errors.Is(err, ErrBundleDigest) {
		t.Errorf("digest mismatch error = %v, want ErrBundleDigest", err)
	}
	// Signature by an unpinned key / keyid not pinned.
	refKey := ref
	refKey.KeyID = "someone-else"
	if _, err := FetchSignedBundle(context.Background(), refKey, opts); !errors.Is(err, ErrBundleSignature) {
		t.Errorf("unpinned keyid error = %v, want ErrBundleSignature", err)
	}
	// Revoked keyid.
	if _, err := FetchSignedBundle(context.Background(), ref, FetchOptions{PinnedKeys: []PinnedKey{pin}, RevokedKeyIDs: []string{pin.KeyID}}); !errors.Is(err, ErrBundleRevoked) {
		t.Errorf("revoked keyid error = %v, want ErrBundleRevoked", err)
	}
	// Size limit: the bundle endpoint returns 5000 bytes with MaxBundleBytes=100.
	refHuge := ref
	refHuge.URL = srv.URL + "/huge"
	small := opts
	small.MaxBundleBytes = 100
	if _, err := FetchSignedBundle(context.Background(), refHuge, small); !errors.Is(err, ErrBundleFetch) {
		t.Errorf("oversize error = %v, want ErrBundleFetch", err)
	}
	// Non-200 upstream.
	ref404 := ref
	ref404.URL = srv.URL + "/missing"
	if _, err := FetchSignedBundle(context.Background(), ref404, opts); !errors.Is(err, ErrBundleFetch) {
		t.Errorf("404 error = %v, want ErrBundleFetch", err)
	}
	// Tampered protocol bytes fail the digest.
	var tamperCount int32
	mux.HandleFunc("/tampered", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&tamperCount, 1)
		_, _ = w.Write(append(append([]byte(nil), protocolBytes...), ' '))
	})
	refT := ref
	refT.URL = srv.URL + "/tampered"
	if _, err := FetchSignedBundle(context.Background(), refT, opts); !errors.Is(err, ErrBundleDigest) {
		t.Errorf("tampered bundle error = %v, want ErrBundleDigest", err)
	}
	// VerifySignedBundleBytes with a 0.1 bundle is rejected (version rule).
	badProto := reSignBundle(t, priv, func(_ map[string][]byte, proto map[string]any) {
		proto["protocol_minor"] = 1
	})
	bp := badProto.Files[fileProtocol]
	bs := ed25519.Sign(priv, bp)
	bsum := sha256.Sum256(bp)
	badRef := SignedBundle{SHA256: "sha256:" + hex.EncodeToString(bsum[:]), KeyID: pin.KeyID}
	if _, err := VerifySignedBundleBytes(bp, bs, badRef, opts); !errors.Is(err, ErrBundleProtocol) {
		t.Errorf("version 0.1 fetched bundle error = %v, want ErrBundleProtocol", err)
	}
}

func TestValidateBundleURL(t *testing.T) {
	ok := []string{
		"https://github.com/SuzumeMCP/suzume-node-protocol/releases/download/v0.2.0/protocol.json",
		"http://localhost:8080/x",
		"http://127.0.0.1/x",
		"http://[::1]:9000/x",
	}
	bad := []string{
		"http://github.com/x", "ftp://github.com/x", "file:///etc/passwd",
		"https://user:pass@github.com/x", "https://github.com/x#frag", "/relative", "",
	}
	for _, u := range ok {
		if _, err := ValidateBundleURL(u); err != nil {
			t.Errorf("ValidateBundleURL(%q) = %v, want ok", u, err)
		}
	}
	for _, u := range bad {
		if _, err := ValidateBundleURL(u); !errors.Is(err, ErrBundleURL) {
			t.Errorf("ValidateBundleURL(%q) = %v, want ErrBundleURL", u, err)
		}
	}
	_ = time.Now
}
