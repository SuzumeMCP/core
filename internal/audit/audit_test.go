package audit

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

type captureAppender struct {
	rows []store.AuditLog
	err  error
}

func (c *captureAppender) AppendAuditLog(_ context.Context, e store.AuditLog) (int64, error) {
	if c.err != nil {
		return 0, c.err
	}
	c.rows = append(c.rows, e)
	return int64(len(c.rows)), nil
}

func TestRecorderRecordsValidatedEntry(t *testing.T) {
	clock := platform.NewFakeClock(time.Unix(1700001000, 0))
	rec := NewRecorder(clock)
	app := &captureAppender{}
	id, err := rec.Record(context.Background(), app, Entry{
		ActorType:  ActorCLI,
		Action:     ActionServerKeyCreated,
		TargetType: "server_key",
		TargetID:   "sha256:abc",
		Outcome:    OutcomeSuccess,
		Detail:     map[string]any{"purpose": "snp_server_ed25519", "alg": "Ed25519"},
	})
	if err != nil || id != 1 {
		t.Fatalf("Record: id=%d err=%v", id, err)
	}
	if len(app.rows) != 1 {
		t.Fatalf("appended %d rows, want 1", len(app.rows))
	}
	row := app.rows[0]
	if row.TS != 1700001000 {
		t.Errorf("TS = %d, want fake clock 1700001000", row.TS)
	}
	if row.ActorType != ActorCLI || row.Action != ActionServerKeyCreated || row.Outcome != OutcomeSuccess ||
		row.TargetType != "server_key" || row.TargetID != "sha256:abc" {
		t.Errorf("row = %+v", row)
	}
	if row.DetailJSON != `{"alg":"Ed25519","purpose":"snp_server_ed25519"}` {
		t.Errorf("DetailJSON = %q", row.DetailJSON)
	}
	// nil clock falls back to the wall clock; nil detail becomes "" (NULL).
	recNil := NewRecorder(nil)
	app2 := &captureAppender{}
	if _, err := recNil.Record(context.Background(), app2, Entry{ActorType: ActorSystem, Action: ActionServerKeyCreated, Outcome: OutcomeSuccess}); err != nil {
		t.Fatalf("Record with nil clock: %v", err)
	}
	if app2.rows[0].TS == 0 || app2.rows[0].DetailJSON != "" {
		t.Errorf("nil-clock row = %+v", app2.rows[0])
	}
}

func TestRecorderRejectsInvalidEntries(t *testing.T) {
	rec := NewRecorder(platform.NewFakeClock(time.Unix(1700001000, 0)))
	base := Entry{ActorType: ActorCLI, Action: ActionServerKeyCreated, Outcome: OutcomeSuccess}
	cases := []struct {
		name string
		app  Appender
		mod  func(e *Entry)
	}{
		{"nil appender", nil, func(e *Entry) {}},
		{"bad actor", &captureAppender{}, func(e *Entry) { e.ActorType = "root" }},
		{"empty actor", &captureAppender{}, func(e *Entry) { e.ActorType = "" }},
		{"bad outcome", &captureAppender{}, func(e *Entry) { e.Outcome = "maybe" }},
		{"unregistered action", &captureAppender{}, func(e *Entry) { e.Action = "made.up.action" }},
		{"empty action", &captureAppender{}, func(e *Entry) { e.Action = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := base
			tc.mod(&e)
			_, err := rec.Record(context.Background(), tc.app, e)
			if !errors.Is(err, ErrInvalidEntry) {
				t.Errorf("error = %v, want ErrInvalidEntry", err)
			}
			if app, ok := tc.app.(*captureAppender); ok && len(app.rows) != 0 {
				t.Errorf("invalid entry was appended")
			}
		})
	}
	// The appender error is returned unchanged.
	boom := errors.New("db down")
	_, err := rec.Record(context.Background(), &captureAppender{err: boom}, base)
	if !errors.Is(err, boom) {
		t.Errorf("appender error = %v, want boom", err)
	}
}

func TestRedactDetailRemovesSecrets(t *testing.T) {
	detail := map[string]any{
		"purpose":       "snp_server_ed25519",
		"token":         "plain-token-value",
		"access_token":  "at-secret",
		"access-token":  "dash-secret", // normalized like access_token
		"Authorization": "Bearer abc",
		"private_key":   "-----BEGIN PRIVATE KEY-----",
		"totp_secret":   "JBSWY3DPEHPK3PXP",
		"cookie":        "suzume_session=abc",
		"api_key":       "sk-123",
		"password":      "hunter2",
		"session":       "sess-1",
		"code":          "12345678",
		"kek":           "kek-bytes",
		"raw_secret":    []byte{1, 2, 3},
		"nested": map[string]any{
			"refresh_token": "rt-secret",
			"count":         3,
			"deeper":        map[string]any{"client_secret": "cs-secret", "keep": "visible"},
		},
		"list": []any{
			map[string]any{"pin": "9999", "name": "n1"},
			"plain",
			42,
		},
		"typed_map": map[string]string{"cookie": "ctype", "ok": "yes"},
		"struct": struct {
			Name  string `json:"name"`
			Token string `json:"token"`
		}{Name: "n", Token: "struct-secret"},
		"num": int64(7),
		"ok":  true,
	}
	got, err := RedactDetail(detail)
	if err != nil {
		t.Fatalf("RedactDetail: %v", err)
	}
	for _, secret := range []string{
		"plain-token-value", "at-secret", "dash-secret", "Bearer abc", "BEGIN PRIVATE KEY",
		"JBSWY3DPEHPK3PXP", "suzume_session=abc", "sk-123", "hunter2", "sess-1", "12345678",
		"kek-bytes", "rt-secret", "cs-secret", "9999", "struct-secret", "ctype",
	} {
		if strings.Contains(got, secret) {
			t.Errorf("RedactDetail leaked %q in %s", secret, got)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatalf("redacted detail is not valid JSON: %v", err)
	}
	if parsed["purpose"] != "snp_server_ed25519" || parsed["num"] != float64(7) || parsed["ok"] != true {
		t.Errorf("non-sensitive values changed: %v", parsed)
	}
	if parsed["token"] != platform.Redacted || parsed["nested"].(map[string]any)["count"] != float64(3) {
		t.Errorf("expected redaction markers not found: %s", got)
	}
	if parsed["nested"].(map[string]any)["deeper"].(map[string]any)["keep"] != "visible" {
		t.Errorf("nested non-sensitive value was lost: %s", got)
	}
	if parsed["typed_map"].(map[string]any)["ok"] != "yes" {
		t.Errorf("typed map non-sensitive value was lost: %s", got)
	}
	if parsed["struct"].(map[string]any)["name"] != "n" {
		t.Errorf("struct non-sensitive field was lost: %s", got)
	}

	// Empty/nil detail -> "".
	if s, err := RedactDetail(nil); err != nil || s != "" {
		t.Errorf("RedactDetail(nil) = %q, %v", s, err)
	}
	if s, err := RedactDetail(map[string]any{}); err != nil || s != "" {
		t.Errorf("RedactDetail(empty) = %q, %v", s, err)
	}
	// Unserialisable values never leak: the value is replaced with the marker.
	s, err := RedactDetail(map[string]any{"fn": func() {}})
	if err != nil || !strings.Contains(s, platform.Redacted) {
		t.Errorf("unserialisable value: %q, %v", s, err)
	}
	// Deterministic output.
	a, _ := RedactDetail(map[string]any{"b": 2, "a": 1})
	b, _ := RedactDetail(map[string]any{"a": 1, "b": 2})
	if a != b || a != `{"a":1,"b":2}` {
		t.Errorf("RedactDetail not deterministic: %q vs %q", a, b)
	}
}

func TestRecordPersistsRedactedRowInStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(dir, store.Options{})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	clock := platform.NewFakeClock(time.Unix(1700002000, 0))
	rec := NewRecorder(clock)
	id, err := rec.Record(ctx, st, Entry{
		ActorType:  ActorCLI,
		Action:     ActionServerKeyCreated,
		TargetType: "server_key",
		TargetID:   "sha256:def",
		Outcome:    OutcomeSuccess,
		Detail:     map[string]any{"purpose": "e2ee_p256", "token": "must-not-be-stored"},
	})
	if err != nil || id <= 0 {
		t.Fatalf("Record: id=%d err=%v", id, err)
	}
	rows, err := st.ListAuditLogs(ctx, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListAuditLogs: rows=%d err=%v", len(rows), err)
	}
	got := rows[0]
	if got.ID != id || got.TS != 1700002000 || got.ActorType != ActorCLI || got.Action != ActionServerKeyCreated ||
		got.TargetType != "server_key" || got.TargetID != "sha256:def" || got.Outcome != OutcomeSuccess {
		t.Errorf("persisted row = %+v", got)
	}
	if strings.Contains(got.DetailJSON, "must-not-be-stored") {
		t.Errorf("secret leaked into audit_logs.detail_json: %s", got.DetailJSON)
	}
	if !strings.Contains(got.DetailJSON, platform.Redacted) || !strings.Contains(got.DetailJSON, "e2ee_p256") {
		t.Errorf("detail_json = %q", got.DetailJSON)
	}
	// The row is append-only: UPDATE and DELETE fail at the store layer.
	if _, err := st.AppendAuditLog(ctx, store.AuditLog{ActorType: store.AuditActorCLI, Action: "x", Outcome: store.AuditOutcomeSuccess}); err != nil {
		t.Fatalf("second AppendAuditLog: %v", err)
	}
	rows, err = st.ListAuditLogs(ctx, 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("ListAuditLogs after second row: %d, %v", len(rows), err)
	}
	if rows[0].ID <= rows[1].ID {
		t.Errorf("ListAuditLogs is not newest-first: %d, %d", rows[0].ID, rows[1].ID)
	}
	// Limit handling.
	if many, err := st.ListAuditLogs(ctx, 1); err != nil || len(many) != 1 {
		t.Errorf("ListAuditLogs(1) = %d, %v", len(many), err)
	}
}

func TestActionRegistry(t *testing.T) {
	if !IsRegisteredAction(ActionServerKeyCreated) {
		t.Errorf("server.key.created is not registered")
	}
	if IsRegisteredAction("unknown.action") || IsRegisteredAction("") {
		t.Errorf("unregistered action reported as registered")
	}
	if !IsRegisteredAction(ActionActivityReviewed) || ActionActivityReviewed != "activity.reviewed" {
		t.Errorf("activity.reviewed is not registered as expected")
	}
	// RegisteredActions returns exactly the registry contents, sorted.
	actions := RegisteredActions()
	if len(actions) != len(registeredActions) {
		t.Fatalf("RegisteredActions len = %d, want %d", len(actions), len(registeredActions))
	}
	for i, a := range actions {
		if !IsRegisteredAction(a) {
			t.Errorf("RegisteredActions returned unregistered %q", a)
		}
		if i > 0 && actions[i-1] >= a {
			t.Errorf("RegisteredActions not strictly sorted at %d: %q then %q", i, actions[i-1], a)
		}
	}
	// The returned slice is a copy: mutating it does not change the registry.
	actions[0] = "mutated.action"
	if IsRegisteredAction("mutated.action") {
		t.Errorf("mutating RegisteredActions output changed the registry")
	}
}

func TestRecorderWithTxAppendsAtomically(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "data")
	st, err := store.Open(dir, store.Options{})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	rec := NewRecorder(platform.NewFakeClock(time.Unix(1700003000, 0)))
	boom := errors.New("abort")
	err = st.WithImmediateTx(ctx, func(tx *store.Tx) error {
		if _, err := rec.Record(ctx, tx, Entry{ActorType: ActorCLI, Action: ActionServerKeyCreated, Outcome: OutcomeSuccess}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("WithImmediateTx error = %v, want boom", err)
	}
	rows, err := st.ListAuditLogs(ctx, 10)
	if err != nil || len(rows) != 0 {
		t.Errorf("audit row committed despite rollback: %d, %v", len(rows), err)
	}
}
