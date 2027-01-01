package platform

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------- Clock

func TestRealClockMovesForward(t *testing.T) {
	var c Clock = RealClock{}
	before := time.Now()
	got := c.Now()
	after := time.Now()
	if got.Before(before.Add(-time.Second)) || got.After(after.Add(time.Second)) {
		t.Fatalf("RealClock.Now() = %v, want within [%v, %v]", got, before, after)
	}
}

func TestFakeClock(t *testing.T) {
	start := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	c := NewFakeClock(start)
	if got := c.Now(); !got.Equal(start) {
		t.Fatalf("Now() = %v, want %v", got, start)
	}
	// The fake clock never moves by itself.
	if got := c.Now(); !got.Equal(start) {
		t.Fatalf("second Now() = %v, want %v", got, start)
	}
	c.Advance(90 * time.Second)
	if got, want := c.Now(), start.Add(90*time.Second); !got.Equal(want) {
		t.Fatalf("after Advance: %v, want %v", got, want)
	}
	c.Advance(-30 * time.Second)
	if got, want := c.Now(), start.Add(60*time.Second); !got.Equal(want) {
		t.Fatalf("after negative Advance: %v, want %v", got, want)
	}
	next := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	c.Set(next)
	if got := c.Now(); !got.Equal(next) {
		t.Fatalf("after Set: %v, want %v", got, next)
	}
	var iface Clock = c
	_ = iface
}

// ---------------------------------------------------------------- rand

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestNewOpaqueToken(t *testing.T) {
	seen := make(map[string]struct{}, 200)
	for i := 0; i < 200; i++ {
		tok, err := NewOpaqueToken()
		if err != nil {
			t.Fatalf("NewOpaqueToken: %v", err)
		}
		if strings.ContainsAny(tok, "+/=") {
			t.Fatalf("token %q is not unpadded base64url", tok)
		}
		raw, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil {
			t.Fatalf("decode %q: %v", tok, err)
		}
		if len(raw) != 32 {
			t.Fatalf("token carries %d bytes, want 32", len(raw))
		}
		if len(tok) != 43 {
			t.Fatalf("token length = %d, want 43", len(tok))
		}
		if _, dup := seen[tok]; dup {
			t.Fatalf("duplicate token %q", tok)
		}
		seen[tok] = struct{}{}
	}
	if _, err := newOpaqueTokenFrom(errReader{io.ErrUnexpectedEOF}); err == nil {
		t.Fatalf("expected error from failing reader")
	}
}

var code8Re = regexp.MustCompile(`^[0-9]{8}$`)

func TestNewCode8RangeAndPadding(t *testing.T) {
	const n = 20000
	firstDigits := make([]int, 10)
	seenZeroPadded := false
	minSeen, maxSeen := 100_000_000, -1
	for i := 0; i < n; i++ {
		code, err := NewCode8()
		if err != nil {
			t.Fatalf("NewCode8: %v", err)
		}
		if !code8Re.MatchString(code) {
			t.Fatalf("code %q is not 8 decimal digits", code)
		}
		if len(code) != 8 {
			t.Fatalf("code %q length = %d, want 8", code, len(code))
		}
		v := int(code[0]-'0')*10_000_000 + int(code[1]-'0')*1_000_000 + int(code[2]-'0')*100_000 +
			int(code[3]-'0')*10_000 + int(code[4]-'0')*1_000 + int(code[5]-'0')*100 +
			int(code[6]-'0')*10 + int(code[7]-'0')
		if v < 0 || v > 99_999_999 {
			t.Fatalf("code %q out of range", code)
		}
		firstDigits[code[0]-'0']++
		if code[0] == '0' {
			seenZeroPadded = true
		}
		if v < minSeen {
			minSeen = v
		}
		if v > maxSeen {
			maxSeen = v
		}
	}
	if !seenZeroPadded {
		t.Fatalf("no code in %d draws was zero-padded to 8 digits", n)
	}
	if minSeen > 9_999_999 || maxSeen < 90_000_000 {
		t.Fatalf("observed range [%d, %d] does not look uniform over 00000000..99999999", minSeen, maxSeen)
	}
	// Chi-square over the leading digit (9 degrees of freedom, expected n/10).
	exp := float64(n) / 10
	chi := 0.0
	for _, c := range firstDigits {
		d := float64(c) - exp
		chi += d * d / exp
	}
	// p < 0.0001 critical value for df=9 is ~33.7; a biased generator fails this.
	if chi > 33.7 {
		t.Fatalf("leading digit chi-square = %.2f (counts %v), distribution looks biased", chi, firstDigits)
	}
}

func TestNewCode8RejectionSamplingIsDeterministic(t *testing.T) {
	// 0xFFFFFFFF (rejected: >= limit), 4200000000 (rejected: == limit),
	// 0 -> 00000000, 4199999999 -> 99999999, 12345678 -> 12345678.
	var buf bytes.Buffer
	for _, v := range []uint32{math.MaxUint32, 4_200_000_000, 0, 4_199_999_999, 12_345_678} {
		if err := binary.Write(&buf, binary.BigEndian, v); err != nil {
			t.Fatal(err)
		}
	}
	r := bytes.NewReader(buf.Bytes())

	want := []string{"00000000", "99999999", "12345678"}
	for _, w := range want {
		got, err := newCode8From(r)
		if err != nil {
			t.Fatalf("newCode8From: %v", err)
		}
		if got != w {
			t.Fatalf("newCode8From = %q, want %q", got, w)
		}
	}
	if r.Len() != 0 {
		t.Fatalf("reader has %d bytes left; rejection sampling read the wrong number of words", r.Len())
	}
	if _, err := newCode8From(errReader{io.ErrUnexpectedEOF}); err == nil {
		t.Fatalf("expected error from failing reader")
	}
}

func TestFormatCode8ZeroPads(t *testing.T) {
	cases := map[uint32]string{
		0:        "00000000",
		7:        "00000007",
		42:       "00000042",
		1234567:  "01234567",
		99999999: "99999999",
		10000000: "10000000",
		90000000: "90000000",
		42000000: "42000000",
	}
	for v, want := range cases {
		if got := formatCode8(v); got != want {
			t.Errorf("formatCode8(%d) = %q, want %q", v, got, want)
		}
	}
}

func TestNewNonce(t *testing.T) {
	for _, n := range []int{16, 32, 48} {
		a, err := NewNonce(n)
		if err != nil {
			t.Fatalf("NewNonce(%d): %v", n, err)
		}
		b, err := NewNonce(n)
		if err != nil {
			t.Fatalf("NewNonce(%d): %v", n, err)
		}
		if a == b {
			t.Fatalf("NewNonce(%d) returned the same value twice", n)
		}
		raw, err := base64.RawURLEncoding.DecodeString(a)
		if err != nil {
			t.Fatalf("decode nonce: %v", err)
		}
		if len(raw) != n {
			t.Fatalf("nonce decodes to %d bytes, want %d", len(raw), n)
		}
	}
	for _, bad := range []int{0, -1} {
		if _, err := NewNonce(bad); err == nil {
			t.Fatalf("NewNonce(%d) should fail", bad)
		}
	}
}

// ---------------------------------------------------------------- ID

func TestAllPrefixes(t *testing.T) {
	want := []string{
		"owner_", "ai_", "node_", "job_", "file_", "shr_", "upl_", "pair_", "nreq_",
		"apr_", "thr_", "post_", "mail_", "att_", "gr_", "stop_", "gd_", "tf_",
		"tok_", "cli_", "oar_", "cs_", "chl_", "ep_", "wac_", "totp_", "dk_", "rea_", "ng_", "al_",
	}
	if len(AllPrefixes) != len(want) {
		t.Fatalf("AllPrefixes has %d entries, want %d", len(AllPrefixes), len(want))
	}
	for _, w := range want {
		p := Prefix(w)
		if !p.IsValid() {
			t.Errorf("prefix %q is not registered", w)
		}
	}
	if Prefix("bogus_").IsValid() || Prefix("").IsValid() {
		t.Errorf("unregistered prefix reported valid")
	}
}

func TestULIDEncodingIsKnownVector(t *testing.T) {
	var zero [10]byte
	if got := encodeULID(0, zero); got != "00000000000000000000000000" {
		t.Fatalf("encodeULID(0, zero) = %q", got)
	}
	if got := encodeULID(1, zero); got != "00000000010000000000000000" {
		t.Fatalf("encodeULID(1, zero) = %q", got)
	}
	allOnes := [10]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	if got := encodeULID(0xFFFFFFFFFFFF, allOnes); got != "7ZZZZZZZZZZZZZZZZZZZZZZZZZ" {
		t.Fatalf("encodeULID(max, ones) = %q, want 7ZZZZZZZZZZZZZZZZZZZZZZZZZ", got)
	}
	lastOne := [10]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	if got := encodeULID(0, lastOne); got != "00000000000000000000000001" {
		t.Fatalf("encodeULID(0, lastOne) = %q", got)
	}

	// Canonical ULID specification example (timestamp 1469922850259 ms,
	// 2016-07-30T23:54:10.259Z).
	const specVector = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	ms, ent, ok := decodeULID(specVector)
	if !ok {
		t.Fatalf("decodeULID(%q) failed", specVector)
	}
	if ms != 1469922850259 {
		t.Fatalf("spec vector timestamp = %d, want 1469922850259", ms)
	}
	if got := encodeULID(ms, ent); got != specVector {
		t.Fatalf("encodeULID(spec vector) = %q, want %q", got, specVector)
	}
}

func TestGeneratorEncodesTimestampAndEntropy(t *testing.T) {
	ms := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC).UnixMilli()
	clock := NewFakeClock(time.UnixMilli(ms))
	entropyBytes := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A}
	g := NewGeneratorWith(clock, bytes.NewReader(entropyBytes))

	id, err := g.New(PrefixOwner)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if !strings.HasPrefix(id, "owner_") {
		t.Fatalf("id %q lacks owner_ prefix", id)
	}
	body := strings.TrimPrefix(id, "owner_")
	if len(body) != 26 {
		t.Fatalf("ULID body %q has length %d, want 26", body, len(body))
	}
	gotMs, gotEnt, ok := decodeULID(body)
	if !ok {
		t.Fatalf("decodeULID(%q) failed", body)
	}
	if gotMs != ms {
		t.Fatalf("decoded ms = %d, want %d", gotMs, ms)
	}
	if !bytes.Equal(gotEnt[:], entropyBytes) {
		t.Fatalf("decoded entropy = %x, want %x", gotEnt, entropyBytes)
	}
	if err := ValidateID(PrefixOwner, id); err != nil {
		t.Fatalf("ValidateID: %v", err)
	}
	gotTime, ok := UnixMilli(id)
	if !ok || gotTime.UnixMilli() != ms {
		t.Fatalf("UnixMilli(%q) = %v, %v; want %d", id, gotTime, ok, ms)
	}
}

func TestGeneratorIsStrictlyMonotonicInSameMillisecond(t *testing.T) {
	fixed := time.Date(2026, 12, 31, 12, 0, 0, 123_000_000, time.UTC)
	g := NewGenerator(NewFakeClock(fixed))
	const n = 2000
	ids := make([]string, n)
	for i := range ids {
		id, err := g.New(PrefixJob)
		if err != nil {
			t.Fatalf("New #%d: %v", i, err)
		}
		ids[i] = id
		if err := ValidateID(PrefixJob, id); err != nil {
			t.Fatalf("ValidateID(%q): %v", id, err)
		}
	}
	for i := 1; i < n; i++ {
		if !(ids[i-1] < ids[i]) {
			t.Fatalf("ids not strictly increasing at %d: %q >= %q", i, ids[i-1], ids[i])
		}
	}
}

func TestGeneratorBorrowsNextMillisecondOnEntropyOverflow(t *testing.T) {
	fixed := time.Date(2026, 12, 31, 12, 0, 0, 500_000_000, time.UTC)
	ms := fixed.UnixMilli()
	allOnes := bytes.Repeat([]byte{0xFF}, 10)
	g := NewGeneratorWith(NewFakeClock(fixed), bytes.NewReader(allOnes))

	first, err := g.New(PrefixNode)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	second, err := g.New(PrefixNode)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if !(first < second) {
		t.Fatalf("overflow did not keep sequence increasing: %q >= %q", first, second)
	}
	ms2, ent2, ok := decodeULID(strings.TrimPrefix(second, "node_"))
	if !ok {
		t.Fatalf("decode second failed")
	}
	if ms2 != ms+1 {
		t.Fatalf("second id ms = %d, want %d", ms2, ms+1)
	}
	if ent2 != ([10]byte{}) {
		t.Fatalf("second id entropy = %x, want all zero", ent2)
	}
	var _ = allOnes
}

func TestGeneratorStaysMonotonicWhenClockStepsBackwards(t *testing.T) {
	clock := NewFakeClock(time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC))
	g := NewGeneratorWith(clock, bytes.NewReader(bytes.Repeat([]byte{0x00}, 10)))
	first, err := g.New(PrefixFile)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(-time.Hour)
	second, err := g.New(PrefixFile)
	if err != nil {
		t.Fatal(err)
	}
	if !(first < second) {
		t.Fatalf("clock stepping backwards broke monotonicity: %q >= %q", first, second)
	}
	ms, _, _ := decodeULID(strings.TrimPrefix(second, "file_"))
	want := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC).UnixMilli()
	if ms != want {
		t.Fatalf("timestamp went backwards: got %d, want %d", ms, want)
	}
}

func TestGeneratorConcurrentUniqueness(t *testing.T) {
	g := NewGenerator(NewFakeClock(time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)))
	const workers, perWorker = 8, 100
	var wg sync.WaitGroup
	out := make(chan string, workers*perWorker)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				id, err := g.New(PrefixAI)
				if err != nil {
					t.Errorf("New: %v", err)
					return
				}
				out <- id
			}
		}()
	}
	wg.Wait()
	close(out)
	ids := make([]string, 0, workers*perWorker)
	for id := range out {
		if err := ValidateID(PrefixAI, id); err != nil {
			t.Fatalf("ValidateID(%q): %v", id, err)
		}
		ids = append(ids, id)
	}
	if len(ids) != workers*perWorker {
		t.Fatalf("got %d ids, want %d", len(ids), workers*perWorker)
	}
	sort.Strings(ids)
	for i := 1; i < len(ids); i++ {
		if ids[i] == ids[i-1] {
			t.Fatalf("duplicate id %q", ids[i])
		}
	}
}

func TestGeneratorRejectsUnknownPrefixAndReaderErrors(t *testing.T) {
	g := NewGenerator(nil)
	if _, err := g.New(Prefix("bogus_")); !errors.Is(err, ErrInvalidPrefix) {
		t.Fatalf("unknown prefix error = %v, want ErrInvalidPrefix", err)
	}
	g2 := NewGeneratorWith(NewFakeClock(time.Now()), errReader{errors.New("no entropy")})
	if _, err := g2.New(PrefixOwner); err == nil {
		t.Fatalf("expected error from failing entropy reader")
	}
}

func TestNewIDDefaultGenerator(t *testing.T) {
	id, err := NewID(PrefixConsoleSession)
	if err != nil {
		t.Fatalf("NewID: %v", err)
	}
	if err := ValidateID(PrefixConsoleSession, id); err != nil {
		t.Fatalf("ValidateID(%q): %v", id, err)
	}
}

func TestParseAndValidateID(t *testing.T) {
	id, err := NewGeneratorWith(NewFakeClock(time.Now()), nil).New(PrefixGrant)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := ParseID(id); err != nil || p != PrefixGrant {
		t.Fatalf("ParseID(%q) = %q, %v; want %q, nil", id, p, err, PrefixGrant)
	}
	if !IsValidID(id) {
		t.Fatalf("IsValidID(%q) = false", id)
	}
	if err := ValidateID(PrefixStop, id); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("ValidateID with wrong prefix = %v, want ErrInvalidID", err)
	}
	if err := ValidateID(Prefix("bogus_"), id); !errors.Is(err, ErrInvalidPrefix) {
		t.Fatalf("ValidateID with unknown prefix = %v, want ErrInvalidPrefix", err)
	}

	body := strings.TrimPrefix(id, "gr_")
	bad := []string{
		"",
		"gr_",
		"gr_" + strings.ToLower(body),        // lowercase is not canonical
		"gr_" + body[:25],                    // too short
		"gr_" + body + "0",                   // too long
		"gr_" + "8" + body[1:],               // timestamp overflow (first char > 7)
		"gr_" + "I" + body[1:],               // Crockford excludes I
		"gr_" + "L" + body[1:],               // Crockford excludes L
		"gr_" + "O" + body[1:],               // Crockford excludes O
		"gr_" + "U" + body[1:],               // Crockford excludes U
		"bogus_" + body,                      // unknown prefix
		body,                                 // no prefix
		"gr_" + "0000000000000000000000000-", // invalid character
	}
	for _, s := range bad {
		if IsValidID(s) {
			t.Errorf("IsValidID(%q) = true, want false", s)
		}
		if _, err := ParseID(s); err == nil {
			t.Errorf("ParseID(%q) succeeded, want error", s)
		}
	}
	if _, ok := UnixMilli("not-an-id"); ok {
		t.Errorf("UnixMilli accepted a malformed id")
	}
	if _, ok := UnixMilli("bogus_" + body); ok {
		t.Errorf("UnixMilli accepted an unknown prefix")
	}
}

func TestReservedNamesAndValidateName(t *testing.T) {
	reserved := []string{
		"system", "admin", "console", "owner", "all", "default", "null", "self", "me", "root", "internal",
	}
	for _, name := range reserved {
		if !IsReservedName(name) {
			t.Errorf("IsReservedName(%q) = false, want true", name)
		}
		if !IsReservedName(strings.ToUpper(name)) {
			t.Errorf("IsReservedName(%q) = false (case-insensitive expected)", strings.ToUpper(name))
		}
		if !IsReservedName("  " + name + " ") {
			t.Errorf("IsReservedName(%q) = false (surrounding whitespace ignored expected)", name)
		}
		if err := ValidateName(name); !errors.Is(err, ErrReservedName) {
			t.Errorf("ValidateName(%q) = %v, want ErrReservedName", name, err)
		}
	}
	for _, ok := range []string{"alice", "suzume-user", "ai_worker", "Bob 2"} {
		if IsReservedName(ok) {
			t.Errorf("IsReservedName(%q) = true, want false", ok)
		}
		if err := ValidateName(ok); err != nil {
			t.Errorf("ValidateName(%q) = %v, want nil", ok, err)
		}
	}
	invalid := []string{"", " ", " lead", "trail ", strings.Repeat("a", MaxNameLength+1), "bad\x00name", "bad\nname", string([]byte{0xff, 0xfe})}
	for _, s := range invalid {
		if err := ValidateName(s); !errors.Is(err, ErrInvalidName) {
			t.Errorf("ValidateName(%q) = %v, want ErrInvalidName", s, err)
		}
	}
}

// ---------------------------------------------------------------- logger

func TestLoggerRedactsSensitiveKeysJSON(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(&buf, "json", slog.LevelDebug)

	secrets := []string{
		"Bearer super-secret-jwt",
		"tok_access_1234567890",
		"tok_refresh_1234567890",
		"pw-hunter2",
		"client-secret-value",
		"totp-secret-value",
		"-----BEGIN PRIVATE KEY-----",
		"sid=cookie-value",
		"12345678",
		"map-secret-value",
		"slice-secret-value",
		"group-secret-value",
		"with-attrs-secret-value",
		"custom-secret-value",
	}
	log.Info("login",
		"authorization", secrets[0],
		"access_token", secrets[1],
		"refresh_token", secrets[2],
		"password", secrets[3],
		"client_secret", secrets[4],
		"totp_secret", secrets[5],
		"private_key", secrets[6],
		"cookie", secrets[7],
		"code", secrets[8],
		slog.Any("payload", map[string]any{
			"client_secret": "map-secret-value",
			"nested":        map[string]any{"password": "map-secret-value"},
			"items":         []any{map[string]any{"token": "slice-secret-value"}, "plain"},
			"user":          "alice",
		}),
		slog.Group("req", "cookie", "group-secret-value", "method", "POST", slog.Group("inner", "token", "group-secret-value")),
		"user", "alice",
	)
	log.With("refresh_token", "with-attrs-secret-value", "component", "oauth").Info("rotated")
	log.Info("custom", "x_custom_token", "custom-secret-value", "visible", "ok")

	out := buf.String()
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("log output leaked secret %q:\n%s", s, out)
		}
	}
	if strings.Count(out, Redacted) < 12 {
		t.Errorf("expected many %s markers, got output:\n%s", Redacted, out)
	}
	for _, keep := range []string{"alice", "POST", "component", "oauth", "visible", "ok"} {
		if !strings.Contains(out, keep) {
			t.Errorf("log output lost non-sensitive value %q:\n%s", keep, out)
		}
	}
	// Every line must remain valid JSON.
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Errorf("log line is not JSON: %v\n%s", err, line)
		}
	}
}

func TestLoggerRedactsSensitiveKeysTextAndLevel(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(&buf, "text", slog.LevelWarn)
	log.Debug("hidden", "password", "debug-password")
	log.Info("hidden", "password", "info-password")
	if buf.Len() != 0 {
		t.Fatalf("records below level were logged: %s", buf.String())
	}
	log.Warn("unusual", "password", "text-password", "reason", "expired")
	out := buf.String()
	if strings.Contains(out, "text-password") {
		t.Fatalf("text handler leaked password: %s", out)
	}
	if !strings.Contains(out, Redacted) || !strings.Contains(out, "expired") {
		t.Fatalf("text output missing redaction marker or reason: %s", out)
	}
}

func TestLoggerExtraSensitiveKeysAndUnloggableValues(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(&buf, "json", slog.LevelInfo, "x-session-ref", "CUSTOM_KEY")
	log.Info("x", "x_session_ref", "extra-secret-1", "CUSTOM_KEY", "extra-secret-2")
	log.Info("y", slog.Any("fn", func() {}))
	out := buf.String()
	if strings.Contains(out, "extra-secret") {
		t.Fatalf("extra sensitive keys leaked: %s", out)
	}
	if !strings.Contains(out, "unloggable") {
		t.Fatalf("unloggable value was not replaced safely: %s", out)
	}
}

func TestIsSensitiveKey(t *testing.T) {
	sensitive := []string{
		"authorization", "Authorization", "proxy_authorization", "token", "access_token",
		"refresh_token", "secret", "client_secret", "totp_secret", "private_key", "cookie",
		"Set-Cookie", "password", "code", "auth_code", "totp_code", "api_key", "X-API-Key",
		"x-custom-token", "recovery_code", "dpop_signature",
	}
	for _, k := range sensitive {
		if !IsSensitiveKey(k) {
			t.Errorf("IsSensitiveKey(%q) = false, want true", k)
		}
	}
	notSensitive := []string{"user", "method", "status", "error_code", "token_type", "request_id", "ip_hash", "count", ""}
	for _, k := range notSensitive {
		if IsSensitiveKey(k) {
			t.Errorf("IsSensitiveKey(%q) = true, want false", k)
		}
	}
}

// ---------------------------------------------------------------- net

func TestHashIPAndUserAgent(t *testing.T) {
	salt := []byte("test-salt-0123456789")
	h1, err := HashIP(salt, "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if len(h1) != 64 || strings.ToLower(h1) != h1 {
		t.Fatalf("HashIP = %q, want 64 lowercase hex characters", h1)
	}
	for _, equivalent := range []string{"203.0.113.9", " 203.0.113.9 ", "203.0.113.9:54321", "::ffff:203.0.113.9", "[::ffff:203.0.113.9]:443"} {
		got, err := HashIP(salt, equivalent)
		if err != nil {
			t.Fatalf("HashIP(%q): %v", equivalent, err)
		}
		if got != h1 {
			t.Errorf("HashIP(%q) = %q, want equal to %q", equivalent, got, h1)
		}
	}
	h2, _ := HashIP(salt, "203.0.113.10")
	if h2 == h1 {
		t.Errorf("different IPs produced the same hash")
	}
	h3, _ := HashIP([]byte("another-salt-9876543210"), "203.0.113.9")
	if h3 == h1 {
		t.Errorf("different salts produced the same hash")
	}
	ua1, err := HashUserAgent(salt, "Mozilla/5.0 Test")
	if err != nil {
		t.Fatal(err)
	}
	ua2, _ := HashUserAgent(salt, "Mozilla/5.0 Other")
	if len(ua1) != 64 || ua1 == ua2 {
		t.Fatalf("HashUserAgent unexpected: %q vs %q", ua1, ua2)
	}
	if ua1 == h1 {
		t.Errorf("IP hash and UA hash collide")
	}
	uaAgain, _ := HashUserAgent(salt, "Mozilla/5.0 Test")
	if uaAgain != ua1 {
		t.Errorf("HashUserAgent is not deterministic")
	}
	if _, err := HashIP(nil, "203.0.113.9"); !errors.Is(err, ErrEmptySalt) {
		t.Errorf("HashIP with empty salt = %v, want ErrEmptySalt", err)
	}
	if _, err := HashUserAgent([]byte{}, "ua"); !errors.Is(err, ErrEmptySalt) {
		t.Errorf("HashUserAgent with empty salt = %v, want ErrEmptySalt", err)
	}
}

func mustTrust(t *testing.T, cidrs ...string) *ProxyTrust {
	t.Helper()
	tr, err := NewProxyTrust(cidrs)
	if err != nil {
		t.Fatalf("NewProxyTrust(%v): %v", cidrs, err)
	}
	return tr
}

func request(remote, xff, cf string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	if cf != "" {
		r.Header.Set("CF-Connecting-IP", cf)
	}
	return r
}

func TestProxyTrustEmptyNeverBelievesForwardingHeaders(t *testing.T) {
	cases := []*ProxyTrust{
		mustTrust(t),
		nil,
	}
	for i, tr := range cases {
		if tr.TrustsAny() {
			t.Fatalf("case %d: empty trust list reports TrustsAny", i)
		}
		r := request("203.0.113.9:12345", "198.51.100.1", "198.51.100.2")
		got := tr.ClientIP(r)
		if got != netip.MustParseAddr("203.0.113.9") {
			t.Fatalf("case %d: ClientIP = %v, want RemoteAddr 203.0.113.9", i, got)
		}
	}
}

func TestProxyTrustIgnoresHeadersFromUntrustedPeer(t *testing.T) {
	tr := mustTrust(t, "10.0.0.0/8", "172.16.0.0/12")
	if !tr.TrustsAny() {
		t.Fatal("TrustsAny = false")
	}
	r := request("192.0.2.50:443", "198.51.100.1, 10.0.0.1", "198.51.100.2")
	if got := tr.ClientIP(r); got != netip.MustParseAddr("192.0.2.50") {
		t.Fatalf("ClientIP = %v, want untrusted peer 192.0.2.50", got)
	}
}

func TestProxyTrustTrustedPeerResolution(t *testing.T) {
	tr := mustTrust(t, "10.0.0.0/8", "fd00::/8")

	t.Run("xff skips trusted hops right to left", func(t *testing.T) {
		r := request("10.1.2.3:443", "198.51.100.77, 10.9.9.9, 10.0.0.5", "")
		if got := tr.ClientIP(r); got != netip.MustParseAddr("198.51.100.77") {
			t.Fatalf("ClientIP = %v, want 198.51.100.77", got)
		}
	})
	t.Run("cf connecting ip wins", func(t *testing.T) {
		r := request("10.1.2.3:443", "198.51.100.77", "198.51.100.5")
		if got := tr.ClientIP(r); got != netip.MustParseAddr("198.51.100.5") {
			t.Fatalf("ClientIP = %v, want 198.51.100.5", got)
		}
	})
	t.Run("multiple xff headers are combined", func(t *testing.T) {
		r := request("10.1.2.3:443", "", "")
		r.Header.Add("X-Forwarded-For", "198.51.100.77")
		r.Header.Add("X-Forwarded-For", "10.9.9.9")
		if got := tr.ClientIP(r); got != netip.MustParseAddr("198.51.100.77") {
			t.Fatalf("ClientIP = %v, want 198.51.100.77", got)
		}
	})
	t.Run("malformed xff fails closed to the peer", func(t *testing.T) {
		r := request("10.1.2.3:443", "198.51.100.77, not-an-ip", "")
		if got := tr.ClientIP(r); got != netip.MustParseAddr("10.1.2.3") {
			t.Fatalf("ClientIP = %v, want trusted peer 10.1.2.3", got)
		}
	})
	t.Run("malformed cf header falls back to xff", func(t *testing.T) {
		r := request("10.1.2.3:443", "198.51.100.77", "garbage")
		if got := tr.ClientIP(r); got != netip.MustParseAddr("198.51.100.77") {
			t.Fatalf("ClientIP = %v, want 198.51.100.77", got)
		}
	})
	t.Run("no headers returns peer", func(t *testing.T) {
		r := request("10.1.2.3:443", "", "")
		if got := tr.ClientIP(r); got != netip.MustParseAddr("10.1.2.3") {
			t.Fatalf("ClientIP = %v, want 10.1.2.3", got)
		}
	})
	t.Run("ipv4 mapped peer and hop are normalised", func(t *testing.T) {
		r := request("[::ffff:10.1.2.3]:443", "::ffff:198.51.100.8", "")
		if got := tr.ClientIP(r); got != netip.MustParseAddr("198.51.100.8") {
			t.Fatalf("ClientIP = %v, want unmapped 198.51.100.8", got)
		}
	})
	t.Run("ipv6 trusted proxy", func(t *testing.T) {
		r := request("[fd00::1]:443", "2001:db8::7", "")
		if got := tr.ClientIP(r); got != netip.MustParseAddr("2001:db8::7") {
			t.Fatalf("ClientIP = %v, want 2001:db8::7", got)
		}
	})
}

func TestNewProxyTrustValidation(t *testing.T) {
	for _, bad := range []string{"10.0.0.1", "not-a-cidr", "", "10.0.0.0/33", "fe80::1%eth0/64"} {
		if _, err := NewProxyTrust([]string{bad}); err == nil {
			t.Errorf("NewProxyTrust(%q) succeeded, want error", bad)
		}
	}
	tr := mustTrust(t, " 192.0.2.0/24 ")
	if !tr.IsTrusted(netip.MustParseAddr("192.0.2.7")) {
		t.Errorf("192.0.2.7 should be trusted")
	}
	if tr.IsTrusted(netip.MustParseAddr("192.0.3.7")) {
		t.Errorf("192.0.3.7 should not be trusted")
	}
	if tr.IsTrusted(netip.Addr{}) {
		t.Errorf("invalid address should not be trusted")
	}
}

func TestParseIP(t *testing.T) {
	ok := map[string]string{
		"203.0.113.9":          "203.0.113.9",
		"203.0.113.9:8080":     "203.0.113.9",
		"[2001:db8::1]:443":    "2001:db8::1",
		"2001:db8::1":          "2001:db8::1",
		"::ffff:203.0.113.9":   "203.0.113.9",
		"[fe80::1%25eth0]:443": "fe80::1",
	}
	for in, want := range ok {
		got, good := ParseIP(in)
		if !good || got.String() != want {
			t.Errorf("ParseIP(%q) = %v, %v; want %q, true", in, got, good, want)
		}
	}
	for _, bad := range []string{"", "garbage", "example.com:80", "203.0.113.9:notaport"} {
		if _, good := ParseIP(bad); good {
			t.Errorf("ParseIP(%q) succeeded, want failure", bad)
		}
	}
}
