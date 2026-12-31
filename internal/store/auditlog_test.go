package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
)

// TestAuditLogsAreAppendOnly covers acceptance 2: UPDATE and DELETE on
// audit_logs are rejected by the SQLite triggers, and the row stays intact.
func TestAuditLogsAreAppendOnly(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()

	id, err := st.AppendAuditLog(ctx, AuditLog{
		ActorType:  AuditActorCLI,
		Action:     "server.key.created",
		TargetType: "server_key",
		TargetID:   "sha256:abc",
		Outcome:    AuditOutcomeSuccess,
		DetailJSON: `{"purpose":"snp_server_ed25519"}`,
	})
	if err != nil {
		t.Fatalf("AppendAuditLog: %v", err)
	}
	if id <= 0 {
		t.Fatalf("audit log id = %d, want positive", id)
	}

	var se *Error
	_, rawErr := st.write.ExecContext(ctx, `UPDATE audit_logs SET action = 'tampered' WHERE id = ?`, id)
	err = convertError("update audit_logs", rawErr)
	if !errors.As(err, &se) || se.Kind != KindConstraint || se.Constraint != ConstraintTrigger {
		t.Fatalf("UPDATE audit_logs error = %#v, want Constraint TRIGGER", err)
	}
	if !strings.Contains(err.Error(), "append-only") {
		t.Errorf("UPDATE error = %q, want the append-only trigger message", err.Error())
	}

	_, rawErr = st.write.ExecContext(ctx, `DELETE FROM audit_logs WHERE id = ?`, id)
	err = convertError("delete audit_logs", rawErr)
	if !errors.As(err, &se) || se.Kind != KindConstraint || se.Constraint != ConstraintTrigger {
		t.Fatalf("DELETE audit_logs error = %#v, want Constraint TRIGGER", err)
	}
	if !strings.Contains(err.Error(), "append-only") {
		t.Errorf("DELETE error = %q, want the append-only trigger message", err.Error())
	}

	// Also inside a transaction: the ABORT aborts the statement and leaves the
	// row intact.
	uerr := st.WithTx(ctx, func(tx *Tx) error {
		return txExec(ctx, tx, `UPDATE audit_logs SET outcome = 'failure' WHERE id = ?`, id)
	})
	if !IsKind(uerr, KindConstraint) {
		t.Errorf("tx UPDATE audit_logs error = %v, want KindConstraint", uerr)
	}

	var gotAction, gotOutcome string
	var gotDetail *string
	if err := st.read.QueryRowContext(ctx, `SELECT action, outcome, detail_json FROM audit_logs WHERE id = ?`, id).Scan(&gotAction, &gotOutcome, &gotDetail); err != nil {
		t.Fatalf("read audit row: %v", err)
	}
	if gotAction != "server.key.created" || gotOutcome != AuditOutcomeSuccess {
		t.Errorf("audit row was modified: action=%q outcome=%q", gotAction, gotOutcome)
	}
	if gotDetail == nil || *gotDetail != `{"purpose":"snp_server_ed25519"}` {
		t.Errorf("audit row detail changed: %v", gotDetail)
	}
	var count int
	if err := st.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&count); err != nil || count != 1 {
		t.Errorf("audit_logs count = %d err=%v, want 1", count, err)
	}
}

func TestAppendAuditLogValidation(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()

	base := AuditLog{ActorType: AuditActorSystem, Action: "test.action", Outcome: AuditOutcomeSuccess}
	cases := []struct {
		name string
		mod  func(e *AuditLog)
	}{
		{"bad actor type", func(e *AuditLog) { e.ActorType = "root" }},
		{"bad outcome", func(e *AuditLog) { e.Outcome = "maybe" }},
		{"empty action", func(e *AuditLog) { e.Action = "   " }},
		{"invalid detail json", func(e *AuditLog) { e.DetailJSON = "{not json" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := base
			tc.mod(&e)
			if _, err := st.AppendAuditLog(ctx, e); !IsKind(err, KindInvalid) {
				t.Errorf("%s error = %v, want KindInvalid", tc.name, err)
			}
		})
	}
	var count int
	if err := st.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&count); err != nil || count != 0 {
		t.Errorf("invalid entries reached the table: count=%d err=%v", count, err)
	}
}

func TestAppendAuditLogUsesClockAndNulls(t *testing.T) {
	fake := platform.NewFakeClock(time.Unix(1700000600, 0))
	dir := t.TempDir()
	st, err := Open(dir, Options{Clock: fake})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	ctx := context.Background()
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	id, err := st.AppendAuditLog(ctx, AuditLog{
		ActorType: AuditActorSystem,
		Action:    "system.started",
		Outcome:   AuditOutcomeSuccess,
	})
	if err != nil {
		t.Fatalf("AppendAuditLog: %v", err)
	}
	var ts int64
	var actorID, targetType, targetID, requestID, ipHash, detail *string
	if err := st.read.QueryRowContext(ctx,
		`SELECT ts, actor_id, target_type, target_id, request_id, ip_hash, detail_json FROM audit_logs WHERE id = ?`, id).
		Scan(&ts, &actorID, &targetType, &targetID, &requestID, &ipHash, &detail); err != nil {
		t.Fatalf("read audit row: %v", err)
	}
	if ts != 1700000600 {
		t.Errorf("ts = %d, want fake clock 1700000600", ts)
	}
	for name, p := range map[string]*string{
		"actor_id": actorID, "target_type": targetType, "target_id": targetID,
		"request_id": requestID, "ip_hash": ipHash, "detail_json": detail,
	} {
		if p != nil {
			t.Errorf("%s = %q, want NULL for an empty optional field", name, *p)
		}
	}
}

func TestAppendAuditLogInsideTxRollsBack(t *testing.T) {
	st := openMigratedStore(t)
	ctx := context.Background()
	boom := errors.New("rollback")
	err := st.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.AppendAuditLog(ctx, AuditLog{ActorType: AuditActorCLI, Action: "x", Outcome: AuditOutcomeSuccess}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("WithTx error = %v, want boom", err)
	}
	var count int
	if err := st.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&count); err != nil || count != 0 {
		t.Errorf("audit row survived rollback: count=%d err=%v", count, err)
	}
}
