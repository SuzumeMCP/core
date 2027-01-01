package store

import "context"

// Job-queue SQL (moved from internal/jobs by PR-E2). Statements are constants
// with bound parameters only — no request value is ever concatenated into SQL.
// The only INSERT INTO jobs statement in the repository is sqlInsertJob
// below, executed exclusively through DomainTx.JobInsert.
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
	sqlLiveStop = `UPDATE job_live_sessions SET stopped_reason = ?, ended_at = ?
		WHERE job_id = ? AND ended_at IS NULL`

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
	sqlApprovalExpire        = `UPDATE approvals SET status = 'expired' WHERE id = ? AND status = 'pending' AND expires_at <= ?`
	sqlApprovalDenyCancelled = `UPDATE approvals SET status = 'denied', decided_at = ?, decision_reason = 'job cancelled'
		WHERE id = ? AND status = 'pending'`

	// sqlSelectListJobs is built from constant fragments only; filters are
	// bound parameters (1 = filter active).
	sqlListJobs = `SELECT ` + jobColumns + ` FROM jobs j LEFT JOIN principals p ON p.id = j.principal_id
		WHERE (? = '' OR j.state = ?) AND (? = '' OR j.node_id = ?) AND (? = '' OR j.principal_id = ?)
		ORDER BY j.created_at DESC, j.id DESC LIMIT ?`
	sqlSelectJobsByApproval = `SELECT id FROM jobs WHERE approval_id = ? AND state = 'queued' ORDER BY created_at`

	// ---- read-only verification queries (DomainRead) ----
	sqlJobExists       = `SELECT COUNT(*) FROM jobs WHERE id = ?`
	sqlJobEventCount   = `SELECT COUNT(*) FROM job_events WHERE job_id = ?`
	sqlJobChunkCount   = `SELECT COUNT(*) FROM job_content_chunks WHERE job_id = ?`
	sqlJobLiveCount    = `SELECT COUNT(*) FROM job_live_sessions WHERE job_id = ?`
	sqlJobIdemKeyCount = `SELECT COUNT(*) FROM idempotency_keys WHERE key = ?`
	sqlJobSetArgsJSON  = `UPDATE jobs SET args_json = ? WHERE id = ?`
)

// JobInsertParams carries the columns of one jobs INSERT. Nullable columns
// are passed as any (nil means SQL NULL).
type JobInsertParams struct {
	ID             string
	PrincipalID    string
	NodeID         string
	TargetID       any
	Operation      string
	OperationHash  string
	ArgsJSON       string
	ArgsHash       string
	TimeoutSec     int
	AckWithinSec   int
	Live           int
	FPS            any
	MaxFrames      any
	ExclusiveKey   any
	ApprovalID     any
	IdempotencyKey any
	CreatedAt      int64
}

func (t *DomainTx) queryStrings(ctx context.Context, query string, args []any) ([]string, error) {
	var out []string
	err := t.query(ctx, query, args, func(scan func(dest ...any) error) error {
		var id string
		if serr := scan(&id); serr != nil {
			return serr
		}
		out = append(out, id)
		return nil
	})
	return out, err
}

// JobInsert inserts one jobs row in state 'queued'.
func (t *DomainTx) JobInsert(ctx context.Context, p JobInsertParams) (int64, error) {
	return t.exec(ctx, sqlInsertJob,
		p.ID, p.PrincipalID, p.NodeID, p.TargetID, p.Operation, p.OperationHash,
		p.ArgsJSON, p.ArgsHash, p.TimeoutSec, p.AckWithinSec, p.Live, p.FPS, p.MaxFrames,
		p.ExclusiveKey, p.ApprovalID, p.IdempotencyKey, p.CreatedAt)
}

// JobGet streams the job row with id.
func (t *DomainTx) JobGet(ctx context.Context, id string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlSelectJob, []any{id}, fn)
}

// JobByIdempotencyKey streams the job created under (principal, key).
func (t *DomainTx) JobByIdempotencyKey(ctx context.Context, principalID, key string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlSelectJobByIdem, []any{principalID, key}, fn)
}

// JobQueuedForNode streams the queued jobs of nodeID in FIFO order.
func (t *DomainTx) JobQueuedForNode(ctx context.Context, nodeID string, fn func(scan func(dest ...any) error) error) error {
	return t.query(ctx, sqlSelectQueuedForNode, []any{nodeID}, fn)
}

// JobList streams jobs newest first with optional filters.
func (t *DomainTx) JobList(ctx context.Context, state, nodeID, principalID string, limit int, fn func(scan func(dest ...any) error) error) error {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	return t.query(ctx, sqlListJobs, []any{state, state, nodeID, nodeID, principalID, principalID, limit}, fn)
}

// JobCancelledIDsForNode returns recently cancelled jobs that had been
// delivered so the Node can be told through GET /jobs cancel[].
func (t *DomainTx) JobCancelledIDsForNode(ctx context.Context, nodeID string, since int64) ([]string, error) {
	return t.queryStrings(ctx, sqlSelectCancelForNode, []any{nodeID, since})
}

// JobIDsByApproval returns queued job ids bound to an approval.
func (t *DomainTx) JobIDsByApproval(ctx context.Context, approvalID string) ([]string, error) {
	return t.queryStrings(ctx, sqlSelectJobsByApproval, []any{approvalID})
}

// JobExpiredAckIDs returns delivered jobs past their ack deadline.
func (t *DomainTx) JobExpiredAckIDs(ctx context.Context, now int64) ([]string, error) {
	return t.queryStrings(ctx, sqlSelectExpiredAck, []any{now})
}

// JobLeaseExpiredIDs returns active jobs whose idle lease expired.
func (t *DomainTx) JobLeaseExpiredIDs(ctx context.Context, now int64) ([]string, error) {
	return t.queryStrings(ctx, sqlSelectLeaseExpired, []any{now})
}

// JobSweepFinishedIDs returns terminal jobs finished before cutoff.
func (t *DomainTx) JobSweepFinishedIDs(ctx context.Context, cutoff int64) ([]string, error) {
	return t.queryStrings(ctx, sqlSweepFinishedJobs, []any{cutoff})
}

// JobRequeueExpiredAck returns a delivered job to queued.
func (t *DomainTx) JobRequeueExpiredAck(ctx context.Context, id string) (int64, error) {
	return t.exec(ctx, sqlRequeueExpiredAck, id)
}

// JobMarkDelivered marks a queued job delivered.
func (t *DomainTx) JobMarkDelivered(ctx context.Context, deliveredAt, ackDeadlineAt, leaseExpiresAt int64, id string) (int64, error) {
	return t.exec(ctx, sqlMarkDelivered, deliveredAt, ackDeadlineAt, leaseExpiresAt, id)
}

// JobMarkAcked marks a delivered job acked.
func (t *DomainTx) JobMarkAcked(ctx context.Context, ackedAt, startedAt, leaseExpiresAt int64, id string) (int64, error) {
	return t.exec(ctx, sqlMarkAcked, ackedAt, startedAt, leaseExpiresAt, id)
}

// JobMarkCancelled marks a job cancelled.
func (t *DomainTx) JobMarkCancelled(ctx context.Context, code string, finishedAt int64, id string) (int64, error) {
	return t.exec(ctx, sqlMarkCancelled, code, finishedAt, id)
}

// JobMarkUnknown marks a job unknown.
func (t *DomainTx) JobMarkUnknown(ctx context.Context, finishedAt int64, id string) (int64, error) {
	return t.exec(ctx, sqlMarkUnknown, finishedAt, id)
}

// JobMarkExpired marks a job expired.
func (t *DomainTx) JobMarkExpired(ctx context.Context, code string, finishedAt int64, id string) (int64, error) {
	return t.exec(ctx, sqlMarkExpired, code, finishedAt, id)
}

// JobMarkResult stores the terminal result of a job.
func (t *DomainTx) JobMarkResult(ctx context.Context, state, resultState, resultJSON string, errorCode any, finishedAt int64, frameCount int, lastFrameSeq int, id string) (int64, error) {
	return t.exec(ctx, sqlMarkResult, state, resultState, resultJSON, errorCode, finishedAt,
		frameCount, frameCount, lastFrameSeq, lastFrameSeq, id)
}

// JobMarkRejectedFail marks a job failed after a rejected ack.
func (t *DomainTx) JobMarkRejectedFail(ctx context.Context, code string, finishedAt int64, id string) (int64, error) {
	return t.exec(ctx, sqlMarkRejectedFail, code, finishedAt, id)
}

// JobExtendLease extends the idle lease of a job row.
func (t *DomainTx) JobExtendLease(ctx context.Context, lease int64, id string) (int64, error) {
	return t.exec(ctx, sqlExtendLease, lease, id)
}

// JobAddEvents accumulates event_bytes/event_count on a job.
func (t *DomainTx) JobAddEvents(ctx context.Context, addBytes int64, eventCount int, id string) (int64, error) {
	return t.exec(ctx, sqlAddEvents, addBytes, eventCount, id)
}

// JobSetContentTotal sets content_total_bytes.
func (t *DomainTx) JobSetContentTotal(ctx context.Context, total int64, id string) (int64, error) {
	return t.exec(ctx, sqlSetContentTotal, total, id)
}

// JobSetContentProgress sets content_received_bytes and content_sha256.
func (t *DomainTx) JobSetContentProgress(ctx context.Context, received int64, sha any, id string) (int64, error) {
	return t.exec(ctx, sqlSetContentProgress, received, sha, id)
}

// JobAddFrames updates frame_count and last_frame_seq.
func (t *DomainTx) JobAddFrames(ctx context.Context, frames, lastSeq int64, id string) (int64, error) {
	return t.exec(ctx, sqlAddFrames, frames, lastSeq, id)
}

// JobLockGet scans the job_id holding lockKey.
func (t *DomainTx) JobLockGet(ctx context.Context, lockKey string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlLockGet, []any{lockKey}, dest...)
}

// JobLockTake inserts an exclusive_locks row.
func (t *DomainTx) JobLockTake(ctx context.Context, lockKey, jobID string, acquiredAt, leaseExpiresAt int64) (int64, error) {
	return t.exec(ctx, sqlLockTake, lockKey, jobID, acquiredAt, leaseExpiresAt)
}

// JobLockReplace inserts or replaces the exclusive lock for lockKey.
func (t *DomainTx) JobLockReplace(ctx context.Context, lockKey, jobID string, acquiredAt, leaseExpiresAt int64) (int64, error) {
	return t.exec(ctx, sqlLockReplace, lockKey, jobID, acquiredAt, leaseExpiresAt)
}

// JobLockReleaseKey releases lockKey when held by jobID.
func (t *DomainTx) JobLockReleaseKey(ctx context.Context, lockKey, jobID string) (int64, error) {
	return t.exec(ctx, sqlLockReleaseKey, lockKey, jobID)
}

// JobLockReleaseJob releases every exclusive lock held by jobID.
func (t *DomainTx) JobLockReleaseJob(ctx context.Context, jobID string) (int64, error) {
	return t.exec(ctx, sqlLockReleaseJob, jobID)
}

// JobLockExtend extends the lease of lockKey held by jobID.
func (t *DomainTx) JobLockExtend(ctx context.Context, lease int64, lockKey, jobID string) (int64, error) {
	return t.exec(ctx, sqlLockExtend, lease, lockKey, jobID)
}

// JobEventMaxSeq scans COALESCE(MAX(seq),0) of job_events.
func (t *DomainTx) JobEventMaxSeq(ctx context.Context, jobID string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlEventMaxSeq, []any{jobID}, dest...)
}

// JobEventExists scans the seq of one job_events row.
func (t *DomainTx) JobEventExists(ctx context.Context, jobID string, seq int64, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlEventExists, []any{jobID, seq}, dest...)
}

// JobEventInsert inserts one job_events row.
func (t *DomainTx) JobEventInsert(ctx context.Context, jobID string, seq int64, typ string, stream any, encoding string, charset any, data []byte, metaJSON any, now int64) (int64, error) {
	return t.exec(ctx, sqlEventInsert, jobID, seq, typ, stream, encoding, charset, data, metaJSON, now)
}

// JobChunkGet scans one job_content_chunks row.
func (t *DomainTx) JobChunkGet(ctx context.Context, jobID, direction string, chunkNo int64, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlChunkGet, []any{jobID, direction, chunkNo}, dest...)
}

// JobChunkInsert inserts one job_content_chunks row.
func (t *DomainTx) JobChunkInsert(ctx context.Context, jobID, direction string, chunkNo, offset, length int64, sha string, tempPath any, receivedAt int64) (int64, error) {
	return t.exec(ctx, sqlChunkInsert, jobID, direction, chunkNo, offset, length, sha, tempPath, receivedAt)
}

// JobChunkDelete deletes one job_content_chunks row.
func (t *DomainTx) JobChunkDelete(ctx context.Context, jobID, direction string, chunkNo int64) (int64, error) {
	return t.exec(ctx, sqlChunkDelete, jobID, direction, chunkNo)
}

// JobLiveGet scans one job_live_sessions row.
func (t *DomainTx) JobLiveGet(ctx context.Context, jobID string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlLiveGet, []any{jobID}, dest...)
}

// JobLiveInsert inserts one job_live_sessions row.
func (t *DomainTx) JobLiveInsert(ctx context.Context, jobID string, fps int64, maxFrames any, tokens float64, lastRefill, startedAt int64) (int64, error) {
	return t.exec(ctx, sqlLiveInsert, jobID, fps, maxFrames, tokens, lastRefill, startedAt)
}

// JobLiveSave updates the live session token bucket and counters.
func (t *DomainTx) JobLiveSave(ctx context.Context, tokens float64, lastRefill, framesSent int64, lastFrameAt, stopped, endedAt any, jobID string) (int64, error) {
	return t.exec(ctx, sqlLiveSave, tokens, lastRefill, framesSent, lastFrameAt, stopped, endedAt, jobID)
}

// JobLiveStop ends a live session with a stop reason.
func (t *DomainTx) JobLiveStop(ctx context.Context, reason string, now int64, jobID string) (int64, error) {
	return t.exec(ctx, sqlLiveStop, reason, now, jobID)
}

// JobApprovalExpire marks a due pending approval expired.
func (t *DomainTx) JobApprovalExpire(ctx context.Context, id string, now int64) (int64, error) {
	return t.exec(ctx, sqlApprovalExpire, id, now)
}

// JobApprovalDenyCancelled denies a pending approval of a cancelled job.
func (t *DomainTx) JobApprovalDenyCancelled(ctx context.Context, now int64, approvalID string) (int64, error) {
	return t.exec(ctx, sqlApprovalDenyCancelled, now, approvalID)
}

// JobIdemPrune deletes the expired idempotency keys of a principal.
func (t *DomainTx) JobIdemPrune(ctx context.Context, principalID string, now int64) (int64, error) {
	return t.exec(ctx, sqlIdemPrune, principalID, now)
}

// JobIdemGet scans one idempotency_keys row.
func (t *DomainTx) JobIdemGet(ctx context.Context, principalID, key string, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlIdemGet, []any{principalID, key}, dest...)
}

// JobIdemInsert inserts one idempotency_keys row.
func (t *DomainTx) JobIdemInsert(ctx context.Context, principalID, key, endpoint, requestHash string, status, createdAt, expiresAt int64) (int64, error) {
	return t.exec(ctx, sqlIdemInsert, principalID, key, endpoint, requestHash, status, createdAt, expiresAt)
}

// JobApprovalInsert inserts one pending approvals row.
func (t *DomainTx) JobApprovalInsert(ctx context.Context, id, principalID, kind, nodeID, operation, requestJSON, requestHash string, createdAt, expiresAt int64) (int64, error) {
	return t.exec(ctx, sqlApprovalInsert, id, principalID, kind, nodeID, operation, requestJSON, requestHash, createdAt, expiresAt)
}

// JobSweepDeleteJob deletes a terminal job row (cascading its dependent rows).
func (t *DomainTx) JobSweepDeleteJob(ctx context.Context, id string) (int64, error) {
	return t.exec(ctx, sqlSweepDeleteJob, id)
}

// JobSweepExpiredLocks deletes exclusive_locks rows past their lease.
func (t *DomainTx) JobSweepExpiredLocks(ctx context.Context, now int64) (int64, error) {
	return t.exec(ctx, sqlSweepExpiredLocks, now)
}

// JobSweepExpiredIdemKeys deletes idempotency_keys past expires_at.
func (t *DomainTx) JobSweepExpiredIdemKeys(ctx context.Context, now int64) (int64, error) {
	return t.exec(ctx, sqlSweepExpiredIdemKey, now)
}

// JobSetArgsJSON updates jobs.args_json (used by tests that simulate an
// approved job whose arguments drifted).
func (t *DomainTx) JobSetArgsJSON(ctx context.Context, id, argsJSON string) (int64, error) {
	return t.exec(ctx, sqlJobSetArgsJSON, argsJSON, id)
}

// ---- read-only verification (DomainRead) ----

func (r *DomainRead) readCount(ctx context.Context, query string, args []any) (int64, error) {
	var v int64
	found, err := r.queryRow(ctx, query, args, &v)
	return scannedInt64(found, err, &v)
}

// JobGetRow streams one job row (jobColumns projection) on the read pool.
func (r *DomainRead) JobGetRow(ctx context.Context, id string, fn func(scan func(dest ...any) error) error) error {
	return r.query(ctx, sqlSelectJob, []any{id}, fn)
}

// JobExistsByID reports whether a jobs row with id exists.
func (r *DomainRead) JobExistsByID(ctx context.Context, id string) (bool, error) {
	n, err := r.readCount(ctx, sqlJobExists, []any{id})
	return n > 0, err
}

// JobEventCount returns COUNT(*) of job_events of jobID.
func (r *DomainRead) JobEventCount(ctx context.Context, jobID string) (int64, error) {
	return r.readCount(ctx, sqlJobEventCount, []any{jobID})
}

// JobContentChunkCount returns COUNT(*) of job_content_chunks of jobID.
func (r *DomainRead) JobContentChunkCount(ctx context.Context, jobID string) (int64, error) {
	return r.readCount(ctx, sqlJobChunkCount, []any{jobID})
}

// JobLiveSessionCount returns COUNT(*) of job_live_sessions of jobID.
func (r *DomainRead) JobLiveSessionCount(ctx context.Context, jobID string) (int64, error) {
	return r.readCount(ctx, sqlJobLiveCount, []any{jobID})
}

// JobLockGet scans the job_id holding lockKey on the read pool.
func (r *DomainRead) JobLockGet(ctx context.Context, lockKey string, dest ...any) (bool, error) {
	return r.queryRow(ctx, sqlLockGet, []any{lockKey}, dest...)
}

// JobIdemKeyExists reports whether an idempotency_keys row with key exists.
func (r *DomainRead) JobIdemKeyExists(ctx context.Context, key string) (bool, error) {
	n, err := r.readCount(ctx, sqlJobIdemKeyCount, []any{key})
	return n > 0, err
}
