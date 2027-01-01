package jobs

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/events"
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
	evSvc, eerr := events.New(events.Options{Store: st, Clock: clock})
	if eerr != nil {
		t.Fatalf("events.New: %v", eerr)
	}
	svc, err := New(Options{Store: st, Clock: clock, Events: evSvc})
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
	// idempotency keys through the store repository methods.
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
	for _, p := range []store.Principal{
		{ID: "ai_sweep", Kind: "ai", Name: "ai_sweep", Status: "active", CreatedAt: 1, UpdatedAt: 1},
		{ID: "node_sweep", Kind: "node", Name: "node_sweep", Status: "active", CreatedAt: 1, UpdatedAt: 1},
	} {
		if err := st.CreatePrincipal(ctx, p); err != nil {
			t.Fatalf("CreatePrincipal %s: %v", p.ID, err)
		}
	}
	if err := st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		if _, err := tx.NodeInsert(ctx, "node_sweep", "node_sweep", "", 0, 2, 0, "active", 0, 1); err != nil {
			return err
		}
		for _, j := range jobs {
			if _, err := tx.JobInsert(ctx, store.JobInsertParams{
				ID: j.id, PrincipalID: "ai_sweep", NodeID: "node_sweep", Operation: "std.shell.exec",
				OperationHash: "oph", ArgsJSON: `{"command":"echo hi","cwd":"C:/work"}`, ArgsHash: "ah",
				TimeoutSec: 60, AckWithinSec: 30, CreatedAt: j.created,
			}); err != nil {
				return err
			}
			switch j.state {
			case "succeeded":
				if _, err := tx.JobMarkResult(ctx, "succeeded", "succeeded", `{}`, nil, j.finished, -1, -1, j.id); err != nil {
					return err
				}
			case "unknown":
				if _, err := tx.JobMarkUnknown(ctx, j.finished, j.id); err != nil {
					return err
				}
			case "delivered":
				if _, err := tx.JobMarkDelivered(ctx, j.created, j.ackUntil, j.leaseUntil, j.id); err != nil {
					return err
				}
			case "running":
				if _, err := tx.JobMarkDelivered(ctx, j.created, j.created+3600, j.leaseUntil, j.id); err != nil {
					return err
				}
				if _, err := tx.JobMarkAcked(ctx, j.created, j.created, j.leaseUntil, j.id); err != nil {
					return err
				}
			}
		}
		// Dependent rows of the old finished job (all must go via CASCADE) and
		// of the recent finished job (all must stay).
		for _, jid := range []string{jobOldSucceeded, jobRecentSucceeded} {
			if _, err := tx.JobEventInsert(ctx, jid, 1, "output", nil, "utf8", nil, []byte("hi"), nil, now-8*day); err != nil {
				return err
			}
			if _, err := tx.JobChunkInsert(ctx, jid, "download", 1, 0, 2, "sha", nil, now-8*day); err != nil {
				return err
			}
			if _, err := tx.JobLiveInsert(ctx, jid, 5, nil, 1, now-8*day, now-8*day); err != nil {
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
			if _, err := tx.JobLockTake(ctx, l.key, l.job, now-10*day, l.until); err != nil {
				return err
			}
		}
		// Idempotency keys: expired and fresh.
		if _, err := tx.JobIdemInsert(ctx, "ai_sweep", "k_old", "mcp:file_write", "rh", 0, now-2*day, now-1); err != nil {
			return err
		}
		if _, err := tx.JobIdemInsert(ctx, "ai_sweep", "k_fresh", "mcp:file_write", "rh", 0, now, now+3600); err != nil {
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

	jobByID := func(id string) (Job, bool) {
		t.Helper()
		var j Job
		var found bool
		if err := st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
			return rx.JobGetRow(ctx, id, func(scan func(dest ...any) error) error {
				jj, serr := scanJob(scan)
				if serr != nil {
					return serr
				}
				j = jj
				found = true
				return nil
			})
		}); err != nil {
			t.Fatalf("JobGetRow %s: %v", id, err)
		}
		return j, found
	}
	countEvents := func(jobID string) int64 {
		t.Helper()
		var n int64
		if err := st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
			var qerr error
			n, qerr = rx.JobEventCount(ctx, jobID)
			return qerr
		}); err != nil {
			t.Fatalf("JobEventCount: %v", err)
		}
		return n
	}
	countChunks := func(jobID string) int64 {
		t.Helper()
		var n int64
		if err := st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
			var qerr error
			n, qerr = rx.JobContentChunkCount(ctx, jobID)
			return qerr
		}); err != nil {
			t.Fatalf("JobContentChunkCount: %v", err)
		}
		return n
	}
	countLive := func(jobID string) int64 {
		t.Helper()
		var n int64
		if err := st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
			var qerr error
			n, qerr = rx.JobLiveSessionCount(ctx, jobID)
			return qerr
		}); err != nil {
			t.Fatalf("JobLiveSessionCount: %v", err)
		}
		return n
	}
	lockExists := func(lockKey string) bool {
		t.Helper()
		foundLock := false
		if err := st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
			var holder string
			ok, qerr := rx.JobLockGet(ctx, lockKey, &holder)
			foundLock = ok
			return qerr
		}); err != nil {
			t.Fatalf("JobLockGet: %v", err)
		}
		return foundLock
	}
	idemExists := func(key string) bool {
		t.Helper()
		foundKey := false
		if err := st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
			ok, qerr := rx.JobIdemKeyExists(ctx, key)
			foundKey = ok
			return qerr
		}); err != nil {
			t.Fatalf("JobIdemKeyExists: %v", err)
		}
		return foundKey
	}
	// Old finished jobs and all their dependent rows are gone.
	if _, ok := jobByID(jobOldSucceeded); ok {
		t.Errorf("old finished job was not deleted")
	}
	if _, ok := jobByID(jobOldUnknown); ok {
		t.Errorf("old unknown job was not deleted")
	}
	if n := countEvents(jobOldSucceeded); n != 0 {
		t.Errorf("job_events of the deleted job were not cascaded")
	}
	if n := countChunks(jobOldSucceeded); n != 0 {
		t.Errorf("job_content_chunks of the deleted job were not cascaded")
	}
	if n := countLive(jobOldSucceeded); n != 0 {
		t.Errorf("job_live_sessions of the deleted job were not cascaded")
	}
	if lockExists("grp|old") {
		t.Errorf("lock of the deleted job remains")
	}
	if _, err := os.Stat(oldContent); !os.IsNotExist(err) {
		t.Errorf("content file of the deleted job still exists: %v", err)
	}
	// In-window and unfinished jobs stay with their dependent rows.
	if _, ok := jobByID(jobRecentSucceeded); !ok {
		t.Errorf("in-window job must stay")
	}
	if _, ok := jobByID(jobOldQueued); !ok {
		t.Errorf("unfinished queued job must stay")
	}
	if n := countEvents(jobRecentSucceeded); n != 1 {
		t.Errorf("job_events of the in-window job were deleted")
	}
	if n := countChunks(jobRecentSucceeded); n != 1 {
		t.Errorf("job_content_chunks of the in-window job were deleted")
	}
	if n := countLive(jobRecentSucceeded); n != 1 {
		t.Errorf("job_live_sessions of the in-window job were deleted")
	}
	if lockExists("grp|recent") {
		t.Errorf("expired lock was not deleted")
	}
	if _, err := os.Stat(recentContent); err != nil {
		t.Errorf("content file of the in-window job must stay: %v", err)
	}
	// Lease expiry: running job -> unknown, lock released.
	if j, ok := jobByID(jobStillRunning); !ok || j.State != "unknown" || j.FinishedAt != now {
		t.Errorf("lease-expired job = %+v (found %v), want unknown finished at %d", j, ok, now)
	}
	if lockExists("grp|running") {
		t.Errorf("lease-expired job still holds its lock")
	}
	// Ack deadline: delivered job is requeued.
	if j, ok := jobByID(jobAckOverdue); !ok || j.State != "queued" {
		t.Errorf("ack-overdue job = %+v (found %v), want queued", j, ok)
	}
	// Idempotency keys: expired deleted, fresh kept.
	if idemExists("k_old") {
		t.Errorf("expired idempotency key was not deleted")
	}
	if !idemExists("k_fresh") {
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
