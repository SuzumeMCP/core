package store

import (
	"context"
	"database/sql"
)

// MCPIdempotency is one mcp_idempotency row (migration 0011). It stores the
// replayable response of an MCP tool call that does not create a job (mail_send,
// file_write, file_edit, board_post_create, file_share_create, ...).
type MCPIdempotency struct {
	PrincipalID  string
	Key          string
	Tool         string
	RequestHash  string
	ResponseJSON string
	CreatedAt    int64
	ExpiresAt    int64
}

// MCPIdempotencyGet returns the unexpired record for (principalID, key). An
// expired record is treated as absent. found=false means no live record.
func (s *Store) MCPIdempotencyGet(ctx context.Context, principalID, key string, now int64) (MCPIdempotency, bool, error) {
	var rec MCPIdempotency
	err := s.read.QueryRowContext(ctx,
		`SELECT principal_id, key, tool, request_hash, response_json, created_at, expires_at
		   FROM mcp_idempotency WHERE principal_id = ? AND key = ? AND expires_at > ?`,
		principalID, key, now).Scan(&rec.PrincipalID, &rec.Key, &rec.Tool, &rec.RequestHash,
		&rec.ResponseJSON, &rec.CreatedAt, &rec.ExpiresAt)
	if err == sql.ErrNoRows {
		return MCPIdempotency{}, false, nil
	}
	if err != nil {
		return MCPIdempotency{}, false, convertError("select mcp_idempotency", err)
	}
	return rec, true, nil
}

// MCPIdempotencyPut prunes expired records of the principal and inserts rec.
// A duplicate (principal_id, key) is returned as KindConstraint (PRIMARY_KEY).
func (s *Store) MCPIdempotencyPut(ctx context.Context, rec MCPIdempotency) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		if _, err := tx.q.ExecContext(ctx,
			`DELETE FROM mcp_idempotency WHERE principal_id = ? AND expires_at <= ?`,
			rec.PrincipalID, rec.CreatedAt); err != nil {
			return convertError("prune mcp_idempotency", err)
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO mcp_idempotency (principal_id, key, tool, request_hash, response_json, created_at, expires_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			rec.PrincipalID, rec.Key, rec.Tool, rec.RequestHash, rec.ResponseJSON, rec.CreatedAt, rec.ExpiresAt); err != nil {
			return convertError("insert mcp_idempotency", err)
		}
		return nil
	})
}
