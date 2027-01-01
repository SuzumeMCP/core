package core

import (
	"context"
	stderrors "errors"
	"fmt"

	"github.com/SuzumeMCP/server/internal/platform"
)

// Periodic sweep (H-02, implementation plan §2.4 "TTL・掃除方針"). Sweep is
// the single use case the 60 s ticker of `serve` calls next to
// events.Service.Prune; it is transport independent and never lets one failing
// sub-sweep stop the rest or crash the running server.

// SweepResult is the per-step report of one periodic cleanup pass. Steps is in
// execution order and carries every step that was attempted.
type SweepResult struct {
	Steps []SweepStepResult
}

// SweepStepResult is the outcome of one sub-sweep of Sweep.
type SweepStepResult struct {
	Name string
	Rows int64
	Err  error
}

// sweepStep is one named sub-sweep. now is the pass timestamp (Unix seconds)
// so every sub-sweep sees the same instant.
type sweepStep struct {
	name string
	run  func(ctx context.Context, now int64) (int64, error)
}

// Sweep runs every periodic cleanup sub-sweep once (plan §2.4, 60 s default):
//
//	files.uploads          files.ExpireUploads (expires open uploads, deletes
//	                       the temp part files and releases reserved_bytes)
//	files.screenshots      files.PruneScreenshots (TTL + LRU)
//	files.share_hit_windows  share_hit_windows older than now - 60
//	oauth.authorize_requests expired -> 'expired', terminal rows > 24 h deleted
//	oauth.auth_codes       expires_at + 600 < now deleted
//	oauth.pending_clients  pending DCR clients past expires_at deleted
//	oauth.unused_clients   approved DCR clients never used (last_used_at IS
//	                       NULL) past approved_at + 30 days deleted
//	oauth.tokens           tokens / token_families > 30 days past expiry/revocation
//	oauth.nonces           expired nonces and dpop_nonces deleted
//	console.sessions       console_sessions / reauth_tokens > 7 days past expiry
//	console.challenges     console_challenges > 7 days past expiry
//	console.lockouts       auth_failures / rate_counters older than 24 h
//	nodes.pairings         due pairings -> expired; terminal pairings > 24 h deleted
//	approvals              due pending approvals -> expired, each one emits
//	                       approval.resolved in the same transaction (PR-E3)
//	jobs                   lease expiry, requeue, finished jobs > 7 days with
//	                       their dependent rows, expired locks and idempotency keys
//
// A failing (or panicking) sub-sweep never stops the others: every error is
// logged through the App logger (when wired), joined with errors.Join and
// returned with the per-step report. Unwired services (nil files, jobs or
// store) are skipped safely.
func (a *App) Sweep(ctx context.Context) (SweepResult, error) {
	if a == nil {
		return SweepResult{}, nil
	}
	return a.runSweep(ctx, a.sweepSteps())
}

// sweepNowUnix is the pass timestamp; a nil clock falls back to the wall
// clock so a partially built App never panics.
func (a *App) sweepNowUnix() int64 {
	if a == nil || a.clock == nil {
		return platform.RealClock{}.Now().Unix()
	}
	return a.clock.Now().Unix()
}

// sweepSteps builds the ordered sub-sweep list. Every step re-checks its
// dependency so a nil service or an unwired store is a silent no-op.
func (a *App) sweepSteps() []sweepStep {
	return []sweepStep{
		{name: "files.uploads", run: func(ctx context.Context, _ int64) (int64, error) {
			if a.files == nil {
				return 0, nil
			}
			ids, e := a.files.ExpireUploads(ctx)
			if e != nil {
				return 0, e
			}
			return int64(len(ids)), nil
		}},
		{name: "files.screenshots", run: func(ctx context.Context, _ int64) (int64, error) {
			if a.files == nil {
				return 0, nil
			}
			a.files.PruneScreenshots(ctx)
			return 0, nil
		}},
		{name: "files.share_hit_windows", run: func(ctx context.Context, _ int64) (int64, error) {
			if a.files == nil {
				return 0, nil
			}
			n, e := a.files.PruneShareHitWindows(ctx)
			if e != nil {
				return 0, e
			}
			return n, nil
		}},
		{name: "oauth.authorize_requests", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			expired, deleted, err := a.st.SweepOAuthAuthorizeRequests(ctx, now)
			if err != nil {
				return 0, err
			}
			return expired + deleted, nil
		}},
		{name: "oauth.auth_codes", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			deleted, err := a.st.SweepOAuthAuthCodes(ctx, now)
			if err != nil {
				return 0, err
			}
			return deleted, nil
		}},
		{name: "oauth.pending_clients", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			return a.st.DeleteExpiredPendingOAuthClients(ctx, now)
		}},
		{name: "oauth.unused_clients", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			return a.st.SweepOAuthUnusedClients(ctx, now)
		}},
		{name: "oauth.tokens", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			tokens, families, err := a.st.SweepOAuthTokens(ctx, now)
			if err != nil {
				return 0, err
			}
			return tokens + families, nil
		}},
		{name: "oauth.nonces", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			nonces, dpop, err := a.st.SweepOAuthNonces(ctx, now)
			if err != nil {
				return 0, err
			}
			return nonces + dpop, nil
		}},
		{name: "console.sessions", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			sessions, reauth, err := a.st.SweepConsoleSessions(ctx, now)
			if err != nil {
				return 0, err
			}
			return sessions + reauth, nil
		}},
		{name: "console.challenges", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			return a.st.SweepConsoleChallenges(ctx, now)
		}},
		{name: "console.lockouts", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			failures, counters, err := a.st.SweepAuthFailuresAndRateCounters(ctx, now)
			if err != nil {
				return 0, err
			}
			return failures + counters, nil
		}},
		{name: "nodes.pairings", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			expired, deleted, err := a.st.SweepNodePairings(ctx, now)
			if err != nil {
				return 0, err
			}
			return expired + deleted, nil
		}},
		{name: "approvals", run: func(ctx context.Context, now int64) (int64, error) {
			if a.st == nil {
				return 0, nil
			}
			n, e := a.expireDueApprovals(ctx, now)
			if e != nil {
				return 0, e
			}
			return n, nil
		}},
		{name: "jobs", run: func(ctx context.Context, _ int64) (int64, error) {
			if a.jobs == nil {
				return 0, nil
			}
			res, e := a.jobs.Sweep(ctx)
			if e != nil {
				return 0, e
			}
			return res.LeasesExpired + res.AcksRequeued + res.JobsDeleted +
				res.LocksDeleted + res.IdempotencyDeleted, nil
		}},
	}
}

// runSweep executes steps in order, isolating failures: each step runs even
// when an earlier one failed or panicked, and all errors are joined at the end.
func (a *App) runSweep(ctx context.Context, steps []sweepStep) (SweepResult, error) {
	res := SweepResult{Steps: make([]SweepStepResult, 0, len(steps))}
	var errs []error
	now := a.sweepNowUnix()
	for _, st := range steps {
		if st.run == nil {
			continue
		}
		rows, err := runSweepStep(ctx, st, now)
		res.Steps = append(res.Steps, SweepStepResult{Name: st.name, Rows: rows, Err: err})
		if err != nil {
			errs = append(errs, fmt.Errorf("sweep %s: %w", st.name, err))
			if a.log != nil {
				a.log.Warn("core: periodic sweep step failed", "step", st.name, "error", err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return res, stderrors.Join(errs...)
	}
	return res, nil
}

// runSweepStep runs one sub-sweep and turns a panic into an error so a
// defective step can never crash the running serve loop.
func runSweepStep(ctx context.Context, st sweepStep, now int64) (rows int64, err error) {
	defer func() {
		if p := recover(); p != nil {
			rows = 0
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return st.run(ctx, now)
}
