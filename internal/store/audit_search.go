package store

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
)

// Console audit-log search (GET /console/v0/audit and the AI activity views
// built on the same append-only table). Every statement below uses bound
// parameters only: request values are never concatenated into SQL.

const (
	// defaultAuditSearchLimit is used when AuditSearchQuery.Limit is <= 0.
	defaultAuditSearchLimit = 100
	// maxAuditSearchLimit caps one search page defensively.
	maxAuditSearchLimit = 500
	// maxReviewTargetsPerQuery bounds the IN (...) list length.
	maxReviewTargetsPerQuery = 500
)

// AuditSearchQuery filters audit_logs rows. Empty strings and zero values
// mean "no filter". Rows are returned newest first (id DESC).
type AuditSearchQuery struct {
	ActorType  string
	ActorID    string
	Action     string
	TargetType string
	TargetID   string
	Outcome    string
	RequestID  string
	Since      int64 // inclusive Unix seconds; 0 = unset
	Until      int64 // inclusive Unix seconds; 0 = unset
	BeforeID   int64 // cursor: only rows with id < BeforeID; 0 = unset
	Limit      int   // default 100, capped at 500
}

const sqlAuditSearchColumns = `id, ts, actor_type, actor_id, action, target_type, target_id, outcome, request_id, ip_hash, detail_json`

// SearchAuditLogs returns one page of audit rows matching q (newest first) and
// whether more rows exist after the page. The page holds at most limit rows.
func (s *Store) SearchAuditLogs(ctx context.Context, q AuditSearchQuery) ([]AuditLogRecord, bool, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = defaultAuditSearchLimit
	}
	if limit > maxAuditSearchLimit {
		limit = maxAuditSearchLimit
	}
	query := `SELECT ` + sqlAuditSearchColumns + ` FROM audit_logs WHERE 1=1`
	args := make([]any, 0, 12)
	if q.ActorType != "" {
		query += ` AND actor_type = ?`
		args = append(args, q.ActorType)
	}
	if q.ActorID != "" {
		query += ` AND actor_id = ?`
		args = append(args, q.ActorID)
	}
	if q.Action != "" {
		query += ` AND action = ?`
		args = append(args, q.Action)
	}
	if q.TargetType != "" {
		query += ` AND target_type = ?`
		args = append(args, q.TargetType)
	}
	if q.TargetID != "" {
		query += ` AND target_id = ?`
		args = append(args, q.TargetID)
	}
	if q.Outcome != "" {
		query += ` AND outcome = ?`
		args = append(args, q.Outcome)
	}
	if q.RequestID != "" {
		query += ` AND request_id = ?`
		args = append(args, q.RequestID)
	}
	if q.Since > 0 {
		query += ` AND ts >= ?`
		args = append(args, q.Since)
	}
	if q.Until > 0 {
		query += ` AND ts <= ?`
		args = append(args, q.Until)
	}
	if q.BeforeID > 0 {
		query += ` AND id < ?`
		args = append(args, q.BeforeID)
	}
	query += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit+1)

	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, false, convertError("search audit_logs", err)
	}
	defer rows.Close()
	out := make([]AuditLogRecord, 0, limit)
	hasMore := false
	for rows.Next() {
		rec, serr := scanAuditLog(rows)
		if serr != nil {
			return nil, false, convertError("scan audit_logs", serr)
		}
		if len(out) >= limit {
			hasMore = true
			break
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, false, convertError("iterate audit_logs", err)
	}
	return out, hasMore, nil
}

// GetAuditLog returns one audit_logs row by id. found is false when the row
// does not exist.
func (s *Store) GetAuditLog(ctx context.Context, id int64) (AuditLogRecord, bool, error) {
	row := s.read.QueryRowContext(ctx,
		`SELECT `+sqlAuditSearchColumns+` FROM audit_logs WHERE id = ?`, id)
	rec, err := scanAuditLog(row)
	if err == sql.ErrNoRows {
		return AuditLogRecord{}, false, nil
	}
	if err != nil {
		return AuditLogRecord{}, false, convertError("select audit_logs by id", err)
	}
	return rec, true, nil
}

// AuditReviewsByTargets returns the review rows (action + target_type) whose
// target_id is one of targetIDs, oldest first. It backs the latest-review
// summary attached to each activity list item.
func (s *Store) AuditReviewsByTargets(ctx context.Context, action, targetType string, targetIDs []int64) ([]AuditLogRecord, error) {
	if len(targetIDs) == 0 {
		return nil, nil
	}
	if len(targetIDs) > maxReviewTargetsPerQuery {
		targetIDs = targetIDs[:maxReviewTargetsPerQuery]
	}
	query := `SELECT ` + sqlAuditSearchColumns + ` FROM audit_logs
		WHERE action = ? AND target_type = ? AND target_id IN (`
	args := make([]any, 0, len(targetIDs)+2)
	args = append(args, action, targetType)
	placeholders := make([]string, 0, len(targetIDs))
	for _, id := range targetIDs {
		placeholders = append(placeholders, "?")
		args = append(args, strconv.FormatInt(id, 10))
	}
	query += strings.Join(placeholders, ",") + `) ORDER BY id ASC`
	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, convertError("select audit reviews", err)
	}
	defer rows.Close()
	out := make([]AuditLogRecord, 0, len(targetIDs))
	for rows.Next() {
		rec, serr := scanAuditLog(rows)
		if serr != nil {
			return nil, convertError("scan audit reviews", serr)
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate audit reviews", err)
	}
	return out, nil
}

// scanAuditLog scans one audit_logs row from *sql.Row or *sql.Rows (rowScanner
// is declared in oauth.go).
func scanAuditLog(row rowScanner) (AuditLogRecord, error) {
	var rec AuditLogRecord
	var actorID, targetType, targetID, requestID, ipHash, detail sql.NullString
	if err := row.Scan(&rec.ID, &rec.TS, &rec.ActorType, &actorID, &rec.Action,
		&targetType, &targetID, &rec.Outcome, &requestID, &ipHash, &detail); err != nil {
		return AuditLogRecord{}, err
	}
	rec.ActorID = actorID.String
	rec.TargetType = targetType.String
	rec.TargetID = targetID.String
	rec.RequestID = requestID.String
	rec.IPHash = ipHash.String
	rec.DetailJSON = detail.String
	return rec, nil
}
