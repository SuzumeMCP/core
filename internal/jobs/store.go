package jobs

import (
	"context"
	"strings"

	"github.com/SuzumeMCP/server/internal/store"
)

// Job-queue SQL. Every statement of the job tables lives in this package
// (PR-12 acceptance: the only INSERT INTO jobs statement is sqlInsertJob
// below; static_test.go fails when the statement appears anywhere else under
// the repository). Statements are constants with bound parameters only — no
// request value is ever concatenated into SQL text.
const (
	jobColumns = `j.id, j.principal_id, COALESCE(p.name,''), j.node_id, COALESCE(j.target_id,''), j.operation,
		j.operation_hash, j.args_json, j.args_hash, j.timeout_sec, j.ack_within_sec, j.state, j.live,
		COALESCE(j.fps,0), COALESCE(j.max_frames,0), COALESCE(j.exclusive_key,''), COALESCE(j.approval_id,''),
		COALESCE(j.idempotency_key,''), COALESCE(j.result_state,''), COALESCE(j.result_json,''), COALESCE(j.error_code,''),
		j.content_total_bytes, j.content_received_bytes, COALESCE(j.content_sha256,''),
		j.events_bytes, j.event_count, j.frame_count, COALESCE(j.last_frame_seq,0),
		j.created_at, COALESCE(j.delivered_at,0), COALESCE(j.ack_deadline_at,0), COALESCE(j.acked_at,0),
		COALESCE(j.started_at,0), COALESCE(j.finished_at,0), COALESCE(j.lease_expires_at,0)`

	sqlInsertJob = `INSERT INTO jobs (id, principal_id, node_id, target_id, operation, operation_hash,
		args_json, args_hash, timeout_sec, ack_within_sec, state, live, fps, max_frames, exclusive_key,
		approval_id, idempotency_key, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?, ?, ?)`

	sqlSelectJob       = `SELECT ` + jobColumns + ` FROM jobs j LEFT JOIN principals p ON p.id = j.principal_id WHERE j.id = ?`
	sqlSelectJobByIdem = `SELECT ` + jobColumns + ` FROM jobs j LEFT JOIN principals p ON p.id = j.principal_id
		WHERE j.principal_id = ? AND j.idempotency_key = ? ORDER BY j.created_at DESC LIMIT 1`
	sqlSelectQueuedForNode = `SELECT ` + jobColumns + ` FROM jobs j LEFT JOIN principals p ON p.id = j.principal_id
		WHERE j.node_id = ? AND j.state = 'queued' ORDER BY j.created_at, j.id`
	sqlSelectCancelForNode = `SELECT id FROM jobs WHERE node_id = ? AND state = 'cancelled'
		AND (COALESCE(delivered_at,0) > 0 OR COALESCE(acked_at,0) > 0) AND COALESCE(finished_at,0) >= ?
		ORDER BY finished_at DESC LIMIT 100`
	sqlSelectJobsForNode = `SELECT ` + jobColumns + ` FROM jobs j LEFT JOIN principals p ON p.id = j.principal_id
		WHERE j.node_id = ? ORDER BY j.created_at DESC, j.id DESC LIMIT ?`
	sqlSelectExpiredAck = `SELECT id FROM jobs WHERE state = 'delivered' AND COALESCE(ack_deadline_at,0) > 0
		AND ack_deadline_at <= ? LIMIT 500`
	sqlSelectLeaseExpired = `SELECT id FROM jobs WHERE state IN ('delivered','acked','running')
		AND COALESCE(lease_expires_at,0) > 0 AND lease_expires_at <= ? LIMIT 500`

	sqlRequeueExpiredAck = `UPDATE jobs SET state = 'queued', delivered_at = NULL, ack_deadline_at = NULL,
		lease_expires_at = NULL WHERE id = ? AND state = 'delivered'`
	sqlMarkDelivered = `UPDATE jobs SET state = 'delivered', delivered_at = ?, ack_deadline_at = ?,
		lease_expires_at = ? WHERE id = ? AND state = 'queued'`
	sqlMarkAcked = `UPDATE jobs SET state = 'acked', acked_at = ?, started_at = ?, lease_expires_at = ?
		WHERE id = ? AND state = 'delivered'`
	sqlMarkCancelled = `UPDATE jobs SET state = 'cancelled', result_state = 'cancelled', error_code = ?,
		finished_at = ?, lease_expires_at = NULL WHERE id = ?`
	sqlMarkUnknown = `UPDATE jobs SET state = 'unknown', result_state = 'unknown', finished_at = ?,
		lease_expires_at = NULL WHERE id = ?`
	sqlMarkExpired = `UPDATE jobs SET state = 'expired', error_code = ?, finished_at = ?,
		lease_expires_at = NULL WHERE id = ?`
	sqlMarkResult = `UPDATE jobs SET state = ?, result_state = ?, result_json = ?, error_code = ?,
		finished_at = ?, lease_expires_at = NULL,
		frame_count = CASE WHEN ? >= 0 THEN ? ELSE frame_count END,
		last_frame_seq = CASE WHEN ? >= 0 THEN ? ELSE last_frame_seq END
		WHERE id = ?`
	sqlMarkRejectedFail = `UPDATE jobs SET state = 'failed', result_state = 'failed', error_code = ?,
		finished_at = ?, lease_expires_at = NULL WHERE id = ?`
	sqlExtendLease        = `UPDATE jobs SET lease_expires_at = ? WHERE id = ? AND state IN ('delivered','acked','running')`
	sqlAddEvents          = `UPDATE jobs SET events_bytes = events_bytes + ?, event_count = event_count + ? WHERE id = ?`
	sqlSetContentTotal    = `UPDATE jobs SET content_total_bytes = ? WHERE id = ?`
	sqlSetContentProgress = `UPDATE jobs SET content_received_bytes = ?, content_sha256 = ? WHERE id = ?`
	sqlAddFrames          = `UPDATE jobs SET frame_count = ?, last_frame_seq = ? WHERE id = ?`

	sqlLockGet  = `SELECT job_id FROM exclusive_locks WHERE lock_key = ?`
	sqlLockTake = `INSERT INTO exclusive_locks (lock_key, job_id, acquired_at, lease_expires_at)
		VALUES (?, ?, ?, ?)`
	sqlLockReplace = `INSERT INTO exclusive_locks (lock_key, job_id, acquired_at, lease_expires_at)
		VALUES (?, ?, ?, ?) ON CONFLICT(lock_key) DO UPDATE SET job_id = excluded.job_id,
		acquired_at = excluded.acquired_at, lease_expires_at = excluded.lease_expires_at`
	sqlLockReleaseKey = `DELETE FROM exclusive_locks WHERE lock_key = ? AND job_id = ?`
	sqlLockReleaseJob = `DELETE FROM exclusive_locks WHERE job_id = ?`
	sqlLockExtend     = `UPDATE exclusive_locks SET lease_expires_at = ? WHERE lock_key = ? AND job_id = ?`

	sqlEventMaxSeq = `SELECT COALESCE(MAX(seq),0) FROM job_events WHERE job_id = ?`
	sqlEventExists = `SELECT seq FROM job_events WHERE job_id = ? AND seq = ?`
	sqlEventInsert = `INSERT INTO job_events (job_id, seq, type, stream, encoding, charset, data, meta_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`

	sqlChunkGet = `SELECT offset, length, sha256 FROM job_content_chunks
		WHERE job_id = ? AND direction = ? AND chunk_no = ?`
	sqlChunkInsert = `INSERT INTO job_content_chunks (job_id, direction, chunk_no, offset, length, sha256,
		temp_path, received_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	sqlChunkDelete = `DELETE FROM job_content_chunks WHERE job_id = ? AND direction = ? AND chunk_no = ?`

	sqlLiveGet = `SELECT fps, COALESCE(max_frames,0), tokens, last_refill_at, frames_sent,
		COALESCE(last_frame_at,0), COALESCE(stopped_reason,''), started_at, COALESCE(ended_at,0)
		FROM job_live_sessions WHERE job_id = ?`
	sqlLiveInsert = `INSERT INTO job_live_sessions (job_id, fps, max_frames, tokens, last_refill_at,
		frames_sent, last_frame_at, started_at) VALUES (?, ?, ?, ?, ?, 0, NULL, ?)`
	sqlLiveSave = `UPDATE job_live_sessions SET tokens = ?, last_refill_at = ?, frames_sent = ?,
		last_frame_at = ?, stopped_reason = ?, ended_at = ? WHERE job_id = ?`

	sqlIdemPrune = `DELETE FROM idempotency_keys WHERE principal_id = ? AND expires_at <= ?`
	sqlIdemGet   = `SELECT endpoint, request_hash, COALESCE(response_status,0), created_at, expires_at
		FROM idempotency_keys WHERE principal_id = ? AND key = ?`
	sqlIdemInsert = `INSERT INTO idempotency_keys (principal_id, key, endpoint, request_hash,
		response_status, response_json_enc, created_at, expires_at) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)`

	// Periodic sweep statements (plan §2.4, H-02). Terminal jobs past the
	// retention window are deleted one by one so the ON DELETE CASCADE of
	// job_events / job_content_chunks / job_live_sessions fires; exclusive_locks
	// (no cascade) is released first.
	sqlSweepFinishedJobs = `SELECT id FROM jobs
		WHERE state IN ('succeeded','failed','cancelled','expired','unknown')
		  AND COALESCE(finished_at,0) > 0 AND finished_at < ?
		ORDER BY finished_at LIMIT 1000`
	sqlSweepDeleteJob      = `DELETE FROM jobs WHERE id = ?`
	sqlSweepExpiredLocks   = `DELETE FROM exclusive_locks WHERE lease_expires_at < ?`
	sqlSweepExpiredIdemKey = `DELETE FROM idempotency_keys WHERE expires_at < ?`

	sqlApprovalInsert = `INSERT INTO approvals (id, principal_id, kind, node_id, operation, request_json,
		request_hash, status, created_at, expires_at, decided_at, decided_by, decision_reason, consumed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, NULL, NULL, NULL, NULL)`

	// sqlSelectListJobs is built from constant fragments only; filters are
	// bound parameters (1 = filter active).
	sqlListJobs = `SELECT ` + jobColumns + ` FROM jobs j LEFT JOIN principals p ON p.id = j.principal_id
		WHERE (? = '' OR j.state = ?) AND (? = '' OR j.node_id = ?) AND (? = '' OR j.principal_id = ?)
		ORDER BY j.created_at DESC, j.id DESC LIMIT ?`
)

// txInsertJob inserts one job row.
func txInsertJob(ctx context.Context, tx *store.DomainTx, j Job, liveFlag bool, fps, maxFrames int) error {
	_, err := tx.Exec(ctx, sqlInsertJob,
		j.ID, j.PrincipalID, j.NodeID, nullStr(j.TargetID), j.Operation, j.OperationHash,
		j.ArgsJSON, j.ArgsHash, j.TimeoutSec, j.AckWithinSec, bool01(liveFlag), nullZero(fps), nullZero(maxFrames),
		nullStr(j.ExclusiveKey), nullStr(j.ApprovalID), nullStr(j.IdempotencyKey), j.CreatedAt)
	return err
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullZero(v int) any {
	if v == 0 {
		return nil
	}
	return v
}

func bool01(b bool) int {
	if b {
		return 1
	}
	return 0
}

// scanJob scans the jobColumns projection.
func scanJob(scan func(dest ...any) error) (Job, error) {
	var j Job
	var live int
	var fps, maxFrames, lastFrameSeq int64
	err := scan(&j.ID, &j.PrincipalID, &j.PrincipalName, &j.NodeID, &j.TargetID, &j.Operation,
		&j.OperationHash, &j.ArgsJSON, &j.ArgsHash, &j.TimeoutSec, &j.AckWithinSec, &j.State, &live,
		&fps, &maxFrames, &j.ExclusiveKey, &j.ApprovalID,
		&j.IdempotencyKey, &j.ResultState, &j.ResultJSON, &j.ErrorCode,
		&j.ContentTotalBytes, &j.ContentReceivedBytes, &j.ContentSHA256,
		&j.EventsBytes, &j.EventCount, &j.FrameCount, &lastFrameSeq,
		&j.CreatedAt, &j.DeliveredAt, &j.AckDeadlineAt, &j.AckedAt,
		&j.StartedAt, &j.FinishedAt, &j.LeaseExpiresAt)
	if err != nil {
		return Job{}, err
	}
	j.Live = live != 0
	if fps > 0 && fps <= MaxFPS {
		v := int(fps)
		j.FPS = &v
	}
	if maxFrames > 0 && maxFrames <= 10000000 {
		v := int(maxFrames)
		j.MaxFrames = &v
	}
	if lastFrameSeq > 0 {
		v := lastFrameSeq
		j.LastFrameSeq = &v
	}
	return j, nil
}

// txGetJob returns one job by id.
func txGetJob(ctx context.Context, tx *store.DomainTx, id string) (Job, bool, error) {
	var j Job
	var found bool
	err := tx.Query(ctx, sqlSelectJob, []any{id}, func(scan func(dest ...any) error) error {
		jj, serr := scanJob(scan)
		if serr != nil {
			return serr
		}
		j = jj
		found = true
		return nil
	})
	if err != nil {
		return Job{}, false, err
	}
	return j, found, nil
}

// txJobByIdempotency finds the job created under (principal, key).
func txJobByIdempotency(ctx context.Context, tx *store.DomainTx, principalID, key string) (Job, bool, error) {
	var j Job
	var found bool
	err := tx.Query(ctx, sqlSelectJobByIdem, []any{principalID, key}, func(scan func(dest ...any) error) error {
		jj, serr := scanJob(scan)
		if serr != nil {
			return serr
		}
		j = jj
		found = true
		return nil
	})
	if err != nil {
		return Job{}, false, err
	}
	return j, found, nil
}

// txQueuedJobsForNode returns the queued jobs of nodeID in FIFO order.
func txQueuedJobsForNode(ctx context.Context, tx *store.DomainTx, nodeID string) ([]Job, error) {
	var out []Job
	err := tx.Query(ctx, sqlSelectQueuedForNode, []any{nodeID}, func(scan func(dest ...any) error) error {
		j, serr := scanJob(scan)
		if serr != nil {
			return serr
		}
		out = append(out, j)
		return nil
	})
	return out, err
}

// txCancelledIDsForNode lists recently cancelled jobs that had been delivered
// so the Node can be told through GET /jobs cancel[].
func txCancelledIDsForNode(ctx context.Context, tx *store.DomainTx, nodeID string, since int64) ([]string, error) {
	var out []string
	err := tx.Query(ctx, sqlSelectCancelForNode, []any{nodeID, since}, func(scan func(dest ...any) error) error {
		var id string
		if serr := scan(&id); serr != nil {
			return serr
		}
		out = append(out, id)
		return nil
	})
	return out, err
}

// txIDsForQuery runs a single-column id query.
func txIDsForQuery(ctx context.Context, tx *store.DomainTx, query string, args []any) ([]string, error) {
	var out []string
	err := tx.Query(ctx, query, args, func(scan func(dest ...any) error) error {
		var id string
		if serr := scan(&id); serr != nil {
			return serr
		}
		out = append(out, id)
		return nil
	})
	return out, err
}

// txListJobs lists jobs newest first with optional filters.
func txListJobs(ctx context.Context, tx *store.DomainTx, state, nodeID, principalID string, limit int) ([]Job, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	var out []Job
	err := tx.Query(ctx, sqlListJobs, []any{state, state, nodeID, nodeID, principalID, principalID, limit}, func(scan func(dest ...any) error) error {
		j, serr := scanJob(scan)
		if serr != nil {
			return serr
		}
		out = append(out, j)
		return nil
	})
	return out, err
}

// JobFilter narrows ListJobs.
type JobFilter struct {
	State       string
	NodeID      string
	PrincipalID string
	Limit       int
}

func validIDPrefix(prefix, id string) bool {
	return strings.HasPrefix(id, prefix) && len(id) <= 64
}
