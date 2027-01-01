package jobs

import (
	"context"
	"os"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

// FinishedJobRetentionSeconds is how long a terminal job and its dependent
// rows are kept after finished_at (implementation plan §2.4: 7 days; there is
// no runtime setting for it yet, so the plan default applies).
const FinishedJobRetentionSeconds int64 = 7 * 86400

// SweepResult reports what one job-queue sweep changed.
type SweepResult struct {
	LeasesExpired      int64
	AcksRequeued       int64
	JobsDeleted        int64
	LocksDeleted       int64
	IdempotencyDeleted int64
}

// Sweep applies the job-queue part of the periodic cleanup (plan §2.4, H-02):
//   - jobs whose 30 s idle lease expired become unknown and lose their lock
//     (txExpireLeases), and delivered jobs past their ack deadline are requeued
//     (txRequeueExpiredAcks), exactly as the delivery path does;
//   - terminal jobs (succeeded, failed, cancelled, expired, unknown) finished
//     more than 7 days ago are deleted. Their dependent rows (job_events,
//     job_content_chunks, job_live_sessions) go with them through ON DELETE
//     CASCADE, the exclusive_locks row (no cascade) is released first, and the
//     job content file is removed after the commit;
//   - exclusive_locks rows whose lease_expires_at has passed are deleted;
//   - idempotency_keys past expires_at are deleted.
//
// A nil Service or an unwired store is a no-op so the periodic caller never
// panics on partial wiring. Errors roll the whole sweep back and are returned
// as a typed *errors.Error.
func (s *Service) Sweep(ctx context.Context) (SweepResult, *errors.Error) {
	var out SweepResult
	if s == nil || s.st == nil {
		return out, nil
	}
	now := s.nowUnix()
	cutoff := now - FinishedJobRetentionSeconds
	var deletedIDs []string
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		expired, lerr := txExpireLeases(ctx, tx, now)
		if lerr != nil {
			return lerr
		}
		requeued, rerr := txRequeueExpiredAcks(ctx, tx, now)
		if rerr != nil {
			return rerr
		}
		ids, serr := txIDsForQuery(ctx, tx, sqlSweepFinishedJobs, []any{cutoff})
		if serr != nil {
			return serr
		}
		for _, id := range ids {
			if err := txReleaseLock(ctx, tx, id); err != nil {
				return err
			}
			if _, derr := tx.Exec(ctx, sqlSweepDeleteJob, id); derr != nil {
				return derr
			}
		}
		locks, lkerr := tx.Exec(ctx, sqlSweepExpiredLocks, now)
		if lkerr != nil {
			return lkerr
		}
		idem, ierr := tx.Exec(ctx, sqlSweepExpiredIdemKey, now)
		if ierr != nil {
			return ierr
		}
		out = SweepResult{
			LeasesExpired:      int64(expired),
			AcksRequeued:       int64(requeued),
			JobsDeleted:        int64(len(ids)),
			LocksDeleted:       locks,
			IdempotencyDeleted: idem,
		}
		deletedIDs = ids
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return SweepResult{}, e
		}
		return SweepResult{}, jobErr("SV_SYS902", "job sweep failed")
	}
	// Best-effort removal of the content files of deleted jobs, after commit.
	for _, id := range deletedIDs {
		if p, e := s.contentDirFor(id); e == nil {
			_ = os.Remove(p)
		}
	}
	return out, nil
}
