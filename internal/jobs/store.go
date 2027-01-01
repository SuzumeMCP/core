package jobs

import (
	"context"
	"strings"

	"github.com/SuzumeMCP/server/internal/store"
)

// Job-queue persistence helpers. Every statement of the job tables lives in
// internal/store (jobs_repo.go); job row inserts are executed solely by
// DomainTx.JobInsert, which Enqueue is the single production caller of
// (verified by static_test.go).

// txInsertJob inserts one job row.
func txInsertJob(ctx context.Context, tx *store.DomainTx, j Job, liveFlag bool, fps, maxFrames int) error {
	_, err := tx.JobInsert(ctx, store.JobInsertParams{
		ID: j.ID, PrincipalID: j.PrincipalID, NodeID: j.NodeID, TargetID: nullStr(j.TargetID),
		Operation: j.Operation, OperationHash: j.OperationHash, ArgsJSON: j.ArgsJSON, ArgsHash: j.ArgsHash,
		TimeoutSec: j.TimeoutSec, AckWithinSec: j.AckWithinSec, Live: bool01(liveFlag),
		FPS: nullZero(fps), MaxFrames: nullZero(maxFrames), ExclusiveKey: nullStr(j.ExclusiveKey),
		ApprovalID: nullStr(j.ApprovalID), IdempotencyKey: nullStr(j.IdempotencyKey), CreatedAt: j.CreatedAt,
	})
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
	err := tx.JobGet(ctx, id, func(scan func(dest ...any) error) error {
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
	err := tx.JobByIdempotencyKey(ctx, principalID, key, func(scan func(dest ...any) error) error {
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
	err := tx.JobQueuedForNode(ctx, nodeID, func(scan func(dest ...any) error) error {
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
	return tx.JobCancelledIDsForNode(ctx, nodeID, since)
}

// txListJobs lists jobs newest first with optional filters.
func txListJobs(ctx context.Context, tx *store.DomainTx, state, nodeID, principalID string, limit int) ([]Job, error) {
	var out []Job
	err := tx.JobList(ctx, state, nodeID, principalID, limit, func(scan func(dest ...any) error) error {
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
