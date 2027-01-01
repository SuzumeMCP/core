package jobs

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// TestJobSweepRetention verifies the job-queue part of the periodic sweep
// (plan §2.4, H-02) with a fake clock: finished jobs past 7 days and their
// dependent rows (job_events, job_content_chunks, job_live_sessions) are
// deleted, in-window and unfinished jobs stay, expired locks and idempotency
// keys are deleted, and idle-lease jobs become unknown.
func TestJobSweepRetention(t *testing.T) {
	ctx := context.Background()
	const day int64 = 86400
	clock := platform.NewFakeClock(time.Unix(1800000000, 0).UTC())
	now := clock.Now().Unix()

	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	svc, err := New(Options{Store: st, Clock: clock})
	if err != nil {
		t.Fatalf("jobs.New: %v", err)
	}
	// Valid job ids (job_ + 26-char Crockford ULID).
	jobOldSucceeded := fmt.Sprintf("job_%026d", 1)
	jobOldUnknown := fmt.Sprintf("job_%026d", 2)
	jobRecentSucceeded := fmt.Sprintf("job_%026d", 3)
	jobStillRunning := fmt.Sprintf("job_%026d", 4)
	jobAckOverdue := fmt.Sprintf("job_%026d", 5)
	jobOldQueued := fmt.Sprintf("job_%026d", 6)

	// Seed principals, a node, jobs with their dependent rows, locks and
	// idempotency keys through the job tables' own transaction handle.
	type jobSeed struct {
		id         string
		state      string
		created    int64
		finished   int64
		leaseUntil int64
		ackUntil   int64
	}
	jobs := []jobSeed{
		{id: jobOldSucceeded, state: "succeeded", created: now - 10*day, finished: now - 8*day},
		{id: jobOldUnknown, state: "unknown", created: now - 9*day, finished: now - 7*day - 1},
		{id: jobRecentSucceeded, state: "succeeded", created: now - 6*day, finished: now - 6*day},
		{id: jobStillRunning, state: "running", created: now - day, leaseUntil: now - 1},
		{id: jobAckOverdue, state: "delivered", created: now - day, ackUntil: now - 1, leaseUntil: now + 30},
		{id: jobOldQueued, state: "queued", created: now - 10*day},
	}
	if err := st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		for _, q := range []string{
			`INSERT INTO principals (id, kind, name, status, created_at, updated_at) VALUES ('ai_sweep', 'ai', 'ai_sweep', 'active', 1, 1)`,
			`INSERT INTO principals (id, kind, name, status, created_at, updated_at) VALUES ('node_sweep', 'node', 'node_sweep', 'active', 1, 1)`,
			`INSERT INTO nodes (node_id, name, verified_protocol_major, verified_protocol_minor, verified_protocol_patch, status, paired_at)
				VALUES ('node_sweep', 'node_sweep', 0, 2, 0, 'active', 1)`,
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		for _, j := range jobs {
			if _, err := tx.Exec(ctx, sqlInsertJob, j.id, "ai_sweep", "node_sweep", nil, "std.shell.exec",
				"oph", `{"command":"echo hi","cwd":"C:/work"}`, "ah", 60, 30, 0, nil, nil, "", nil, nil, j.created); err != nil {
				return err
			}
			var finished, lease, ack any
			if j.finished > 0 {
				finished = j.finished
			}
			if j.leaseUntil > 0 {
				lease = j.leaseUntil
			}
			if j.ackUntil > 0 {
				ack = j.ackUntil
			}
			if _, err := tx.Exec(ctx,
				`UPDATE jobs SET state = ?, finished_at = ?, lease_expires_at = ?, ack_deadline_at = ? WHERE id = ?`,
				j.state, finished, lease, ack, j.id); err != nil {
				return err
			}
		}
		// Dependent rows of the old finished job (all must go via CASCADE) and
		// of the recent finished job (all must stay).
		for _, jid := range []string{jobOldSucceeded, jobRecentSucceeded} {
			if _, err := tx.Exec(ctx,
				`INSERT INTO job_events (job_id, seq, type, encoding, data, created_at) VALUES (?, 1, 'output', 'utf8', ?, ?)`,
				jid, []byte("hi"), now-8*day); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx,
				`INSERT INTO job_content_chunks (job_id, direction, chunk_no, offset, length, sha256, received_at)
					VALUES (?, 'download', 1, 0, 2, 'sha', ?)`, jid, now-8*day); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx,
				`INSERT INTO job_live_sessions (job_id, fps, tokens, last_refill_at, started_at, ended_at)
					VALUES (?, 5, 1, ?, ?, ?)`, jid, now-8*day, now-8*day, now-8*day); err != nil {
				return err
			}
		}
		// Locks: one on the old finished job, one stale expired lock on the
		// recent finished job, one live-lease lock on the running job.
		for _, l := range []struct {
			key, job string
			until    int64
		}{
			{"grp|old", jobOldSucceeded, now - 8*day},
			{"grp|recent", jobRecentSucceeded, now - 1},
			{"grp|running", jobStillRunning, now - 1},
		} {
			if _, err := tx.Exec(ctx,
				`INSERT INTO exclusive_locks (lock_key, job_id, acquired_at, lease_expires_at) VALUES (?, ?, ?, ?)`,
				l.key, l.job, now-10*day, l.until); err != nil {
				return err
			}
		}
		// Idempotency keys: expired and fresh.
		if _, err := tx.Exec(ctx,
			`INSERT INTO idempotency_keys (principal_id, key, endpoint, request_hash, created_at, expires_at)
				VALUES ('ai_sweep', 'k_old', 'mcp:file_write', 'rh', ?, ?)`, now-2*day, now-1); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO idempotency_keys (principal_id, key, endpoint, request_hash, created_at, expires_at)
				VALUES ('ai_sweep', 'k_fresh', 'mcp:file_write', 'rh', ?, ?)`, now, now+3600); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Content files on disk for the old and recent finished jobs.
	oldContent, e := svc.contentDirFor(jobOldSucceeded)
	if e != nil {
		t.Fatalf("contentDirFor old: %v", e)
	}
	recentContent, e := svc.contentDirFor(jobRecentSucceeded)
	if e != nil {
		t.Fatalf("contentDirFor recent: %v", e)
	}
	for _, p := range []string{oldContent, recentContent} {
		if err := os.MkdirAll(svc.contentDir, 0o750); err != nil {
			t.Fatalf("mkdir contentDir: %v", err)
		}
		if err := os.WriteFile(p, []byte("content"), 0o600); err != nil {
			t.Fatalf("write content file: %v", err)
		}
	}

	res, serr := svc.Sweep(ctx)
	if serr != nil {
		t.Fatalf("Sweep: %v", serr)
	}
	if res.JobsDeleted != 2 {
		t.Errorf("JobsDeleted = %d, want 2", res.JobsDeleted)
	}
	if res.LeasesExpired != 1 {
		t.Errorf("LeasesExpired = %d, want 1", res.LeasesExpired)
	}
	if res.AcksRequeued != 1 {
		t.Errorf("AcksRequeued = %d, want 1", res.AcksRequeued)
	}
	if res.IdempotencyDeleted != 1 {
		t.Errorf("IdempotencyDeleted = %d, want 1", res.IdempotencyDeleted)
	}
	if res.LocksDeleted != 1 {
		t.Errorf("LocksDeleted = %d, want 1", res.LocksDeleted)
	}

	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
			_, qerr := rx.QueryRow(ctx, query, args, &n)
			return qerr
		}); err != nil {
			t.Fatalf("count query: %v", err)
		}
		return n
	}
	// Old finished jobs and all their dependent rows are gone.
	if n := count(`SELECT COUNT(*) FROM jobs WHERE id IN (?, ?)`, jobOldSucceeded, jobOldUnknown); n != 0 {
		t.Errorf("old finished jobs were not deleted: %d remain", n)
	}
	if n := count(`SELECT COUNT(*) FROM job_events WHERE job_id = ?`, jobOldSucceeded); n != 0 {
		t.Errorf("job_events of the deleted job were not cascaded")
	}
	if n := count(`SELECT COUNT(*) FROM job_content_chunks WHERE job_id = ?`, jobOldSucceeded); n != 0 {
		t.Errorf("job_content_chunks of the deleted job were not cascaded")
	}
	if n := count(`SELECT COUNT(*) FROM job_live_sessions WHERE job_id = ?`, jobOldSucceeded); n != 0 {
		t.Errorf("job_live_sessions of the deleted job were not cascaded")
	}
	if n := count(`SELECT COUNT(*) FROM exclusive_locks WHERE lock_key = 'grp|old'`); n != 0 {
		t.Errorf("lock of the deleted job remains")
	}
	if _, err := os.Stat(oldContent); !os.IsNotExist(err) {
		t.Errorf("content file of the deleted job still exists: %v", err)
	}
	// In-window and unfinished jobs stay with their dependent rows.
	if n := count(`SELECT COUNT(*) FROM jobs WHERE id IN (?, ?)`, jobRecentSucceeded, jobOldQueued); n != 2 {
		t.Errorf("in-window / unfinished jobs must stay, got %d", n)
	}
	if n := count(`SELECT COUNT(*) FROM job_events WHERE job_id = ?`, jobRecentSucceeded); n != 1 {
		t.Errorf("job_events of the in-window job were deleted")
	}
	if n := count(`SELECT COUNT(*) FROM job_content_chunks WHERE job_id = ?`, jobRecentSucceeded); n != 1 {
		t.Errorf("job_content_chunks of the in-window job were deleted")
	}
	if n := count(`SELECT COUNT(*) FROM job_live_sessions WHERE job_id = ?`, jobRecentSucceeded); n != 1 {
		t.Errorf("job_live_sessions of the in-window job were deleted")
	}
	if n := count(`SELECT COUNT(*) FROM exclusive_locks WHERE lock_key = 'grp|recent'`); n != 0 {
		t.Errorf("expired lock was not deleted")
	}
	if _, err := os.Stat(recentContent); err != nil {
		t.Errorf("content file of the in-window job must stay: %v", err)
	}
	// Lease expiry: running job -> unknown, lock released.
	if n := count(`SELECT COUNT(*) FROM jobs WHERE id = ? AND state = 'unknown' AND finished_at = ?`, jobStillRunning, now); n != 1 {
		t.Errorf("lease-expired job was not marked unknown")
	}
	if n := count(`SELECT COUNT(*) FROM exclusive_locks WHERE lock_key = 'grp|running'`); n != 0 {
		t.Errorf("lease-expired job still holds its lock")
	}
	// Ack deadline: delivered job is requeued.
	if n := count(`SELECT COUNT(*) FROM jobs WHERE id = ? AND state = 'queued'`, jobAckOverdue); n != 1 {
		t.Errorf("ack-overdue job was not requeued")
	}
	// Idempotency keys: expired deleted, fresh kept.
	if n := count(`SELECT COUNT(*) FROM idempotency_keys WHERE key = 'k_old'`); n != 0 {
		t.Errorf("expired idempotency key was not deleted")
	}
	if n := count(`SELECT COUNT(*) FROM idempotency_keys WHERE key = 'k_fresh'`); n != 1 {
		t.Errorf("fresh idempotency key was deleted")
	}
}

func TestJobSweepNilServiceIsNoop(t *testing.T) {
	var svc *Service
	if _, e := svc.Sweep(context.Background()); e != nil {
		t.Fatalf("nil Service Sweep returned %v", e)
	}
	if _, e := (&Service{}).Sweep(context.Background()); e != nil {
		t.Fatalf("unwired Service Sweep returned %v", e)
	}
}
