package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

// audit_logs.actor_type values (plan §2.3.3 CHECK constraint).
const (
	AuditActorOwner  = "owner"
	AuditActorAI     = "ai"
	AuditActorNode   = "node"
	AuditActorClient = "client"
	AuditActorSystem = "system"
	AuditActorCLI    = "cli"
)

// audit_logs.outcome values.
const (
	AuditOutcomeSuccess = "success"
	AuditOutcomeFailure = "failure"
	AuditOutcomeDenied  = "denied"
)

// AuditLog is one append-only audit_logs row. Empty optional strings are
// stored as NULL. DetailJSON must already be redacted by internal/audit: the
// store only checks that it is valid JSON.
type AuditLog struct {
	TS         int64 // Unix seconds; 0 means "now" from the store clock
	ActorType  string
	ActorID    string
	Action     string
	TargetType string
	TargetID   string
	Outcome    string
	RequestID  string
	IPHash     string
	DetailJSON string
}

func validAuditActor(actor string) bool {
	switch actor {
	case AuditActorOwner, AuditActorAI, AuditActorNode, AuditActorClient, AuditActorSystem, AuditActorCLI:
		return true
	}
	return false
}

func validAuditOutcome(outcome string) bool {
	switch outcome {
	case AuditOutcomeSuccess, AuditOutcomeFailure, AuditOutcomeDenied:
		return true
	}
	return false
}

// validateAuditLog rejects malformed rows before they reach SQLite's CHECK
// constraints, with fixed error text (never echoing field values).
func validateAuditLog(e *AuditLog) error {
	if !validAuditActor(e.ActorType) {
		return storeErr(KindInvalid, "audit_logs.actor_type must be one of owner, ai, node, client, system, cli")
	}
	if !validAuditOutcome(e.Outcome) {
		return storeErr(KindInvalid, "audit_logs.outcome must be one of success, failure, denied")
	}
	if strings.TrimSpace(e.Action) == "" {
		return storeErr(KindInvalid, "audit_logs.action is required")
	}
	if e.DetailJSON != "" && !json.Valid([]byte(e.DetailJSON)) {
		return storeErr(KindInvalid, "audit_logs.detail_json must be valid JSON")
	}
	return nil
}

// AppendAuditLog appends one row to audit_logs in its own transaction.
func (s *Store) AppendAuditLog(ctx context.Context, e AuditLog) (int64, error) {
	var id int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		var aerr error
		id, aerr = tx.AppendAuditLog(ctx, e)
		return aerr
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

// AppendAuditLog appends one row to audit_logs inside the caller's
// transaction. Only INSERT is ever issued: UPDATE and DELETE on audit_logs
// are rejected by SQLite triggers (audit_logs_no_update, audit_logs_no_delete).
func (tx *Tx) AppendAuditLog(ctx context.Context, e AuditLog) (int64, error) {
	if err := tx.active(); err != nil {
		return 0, err
	}
	if err := validateAuditLog(&e); err != nil {
		return 0, err
	}
	if e.TS == 0 {
		e.TS = tx.clock.Now().Unix()
	}
	// Static SQL with placeholders only; no value is ever interpolated.
	res, err := tx.q.ExecContext(ctx,
		`INSERT INTO audit_logs (ts, actor_type, actor_id, action, target_type, target_id, outcome, request_id, ip_hash, detail_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.TS, e.ActorType, nullIfEmpty(e.ActorID), e.Action,
		nullIfEmpty(e.TargetType), nullIfEmpty(e.TargetID), e.Outcome,
		nullIfEmpty(e.RequestID), nullIfEmpty(e.IPHash), nullIfEmpty(e.DetailJSON))
	if err != nil {
		return 0, convertError("insert audit_logs", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, convertError("read audit_logs id", err)
	}
	return id, nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// AuditLogRecord is one stored audit_logs row.
type AuditLogRecord struct {
	ID int64
	AuditLog
}

const (
	// defaultAuditListLimit is used when ListAuditLogs is called with limit <= 0.
	defaultAuditListLimit = 100
	// maxAuditListLimit caps ListAuditLogs so a caller cannot request
	// unbounded rows.
	maxAuditListLimit = 1000
)

// ListAuditLogs returns the most recent audit rows (newest first), at most
// limit rows (default 100, capped at 1000). It is read-only.
func (s *Store) ListAuditLogs(ctx context.Context, limit int) ([]AuditLogRecord, error) {
	if limit <= 0 {
		limit = defaultAuditListLimit
	}
	if limit > maxAuditListLimit {
		limit = maxAuditListLimit
	}
	rows, err := s.read.QueryContext(ctx,
		`SELECT id, ts, actor_type, actor_id, action, target_type, target_id, outcome, request_id, ip_hash, detail_json
		   FROM audit_logs
		  ORDER BY id DESC
		  LIMIT ?`, limit)
	if err != nil {
		return nil, convertError("read audit_logs", err)
	}
	defer rows.Close()
	out := make([]AuditLogRecord, 0)
	for rows.Next() {
		var rec AuditLogRecord
		var actorID, targetType, targetID, requestID, ipHash, detail sql.NullString
		if err := rows.Scan(&rec.ID, &rec.TS, &rec.ActorType, &actorID, &rec.Action,
			&targetType, &targetID, &rec.Outcome, &requestID, &ipHash, &detail); err != nil {
			return nil, convertError("scan audit_logs", err)
		}
		rec.ActorID = actorID.String
		rec.TargetType = targetType.String
		rec.TargetID = targetID.String
		rec.RequestID = requestID.String
		rec.IPHash = ipHash.String
		rec.DetailJSON = detail.String
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate audit_logs", err)
	}
	return out, nil
}
