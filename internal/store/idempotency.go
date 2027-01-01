package store

import (
	"context"
	"database/sql"
)

// IdempotencyRecord is one idempotency_keys row (migration 0007, plan §2.3.6).
// It is the single idempotency namespace shared by jobs.Enqueue
// (endpoint='jobs:enqueue') and non-job MCP change tools (endpoint='mcp:<tool>').
// ResponseJSONEnc holds the AES-256-GCM(KEK) encrypted replayable response; a
// plaintext response is never stored (Q6 A).
type IdempotencyRecord struct {
	PrincipalID     string
	Key             string
	Endpoint        string
	RequestHash     string
	ResponseStatus  int64
	ResponseJSONEnc []byte
	CreatedAt       int64
	ExpiresAt       int64
}

// IdempotencyGet returns the unexpired record for (principalID, key). An
// expired record is treated as absent. found=false means no live record.
// A row written by jobs.Enqueue is visible here (same primary key), so a key
// reused across a job and an MCP tool is detected as a conflict by the caller.
func (s *Store) IdempotencyGet(ctx context.Context, principalID, key string, now int64) (IdempotencyRecord, bool, error) {
	var rec IdempotencyRecord
	err := s.read.QueryRowContext(ctx,
		`SELECT principal_id, key, endpoint, request_hash, COALESCE(response_status,0),
		        response_json_enc, created_at, expires_at
		   FROM idempotency_keys WHERE principal_id = ? AND key = ? AND expires_at > ?`,
		principalID, key, now).Scan(&rec.PrincipalID, &rec.Key, &rec.Endpoint, &rec.RequestHash,
		&rec.ResponseStatus, &rec.ResponseJSONEnc, &rec.CreatedAt, &rec.ExpiresAt)
	if err == sql.ErrNoRows {
		return IdempotencyRecord{}, false, nil
	}
	if err != nil {
		return IdempotencyRecord{}, false, convertError("select idempotency_keys", err)
	}
	return rec, true, nil
}

// IdempotencyPut prunes expired records of the principal and inserts rec.
// A duplicate (principal_id, key) is returned as KindConstraint (PRIMARY_KEY).
func (s *Store) IdempotencyPut(ctx context.Context, rec IdempotencyRecord) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		if _, err := tx.q.ExecContext(ctx,
			`DELETE FROM idempotency_keys WHERE principal_id = ? AND expires_at <= ?`,
			rec.PrincipalID, rec.CreatedAt); err != nil {
			return convertError("prune idempotency_keys", err)
		}
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO idempotency_keys (principal_id, key, endpoint, request_hash,
			   response_status, response_json_enc, created_at, expires_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			rec.PrincipalID, rec.Key, rec.Endpoint, rec.RequestHash,
			rec.ResponseStatus, rec.ResponseJSONEnc, rec.CreatedAt, rec.ExpiresAt); err != nil {
			return convertError("insert idempotency_keys", err)
		}
		return nil
	})
}
