package consoleauth

import (
	"context"
	"time"

	"github.com/SuzumeMCP/server/internal/ratelimit"
	"github.com/SuzumeMCP/server/internal/store"
)

// Lockout policy (plan §2.3.3): 5 failures lock (principal_id, IP) for 60
// seconds; every further 5 failures double the delay (60s, 120s, 240s, ...)
// capped at 15 minutes by ratelimit.BackoffDelay. Locks release automatically
// when the clock passes locked_until and a successful authentication clears
// the row.
const (
	authKindLogin    = "console_login"
	authKindReauth   = "console_reauth"
	lockoutThreshold = int64(5)
	lockoutWindowSec = int64(24 * 60 * 60)
)

func lockoutBucket(kind, principalKey, ipHash string) string {
	return kind + "|" + principalKey + "|" + ipHash
}

// checkLockout returns 429 CO_AUT501 with Retry-After while the bucket is
// locked. The lock releases by itself once locked_until has passed.
func (s *Service) checkLockout(ctx context.Context, kind, bucket string) *Fault {
	a, ok, err := s.st.GetAuthFailure(ctx, bucket, kind)
	if err != nil {
		return internalFault("lockout lookup failed")
	}
	now := s.nowUnix()
	if ok && a.HasLock && a.LockedUntil > now {
		f := fault("CO_AUT501", "too many failed attempts; try again later")
		f.RetryAfter = ratelimit.RetryAfterSeconds(time.Duration(a.LockedUntil-now) * time.Second)
		if f.RetryAfter < 1 {
			f.RetryAfter = 1
		}
		return f
	}
	return nil
}

// recordFailure counts one failed attempt for (bucket, kind) and applies the
// graded backoff at every 5th failure.
func (s *Service) recordFailure(ctx context.Context, kind, bucket string) {
	now := s.nowUnix()
	_, err := s.st.RecordAuthFailure(ctx, bucket, kind, now, func(prev store.AuthFailure, exists bool, now int64) store.AuthFailure {
		next := prev
		if !exists {
			next = store.AuthFailure{WindowStartedAt: now}
		}
		// A very old window with no active lock starts over.
		if next.WindowStartedAt == 0 || (now-next.WindowStartedAt > lockoutWindowSec && !(next.HasLock && next.LockedUntil > now)) {
			next.FailureCount = 0
			next.WindowStartedAt = now
			next.BackoffStep = 0
			next.HasLock = false
			next.LockedUntil = 0
		}
		next.FailureCount++
		if next.FailureCount%lockoutThreshold == 0 {
			step := next.FailureCount/lockoutThreshold - 1
			if step < 0 {
				step = 0
			}
			delay := ratelimit.BackoffDelay(int(step))
			next.HasLock = true
			next.LockedUntil = now + int64(delay/time.Second)
			next.BackoffStep = step
		}
		return next
	})
	if err != nil {
		s.log.Error("record auth failure", "error", "store")
	}
}

// clearFailures resets the lockout row after a successful authentication.
func (s *Service) clearFailures(ctx context.Context, kind, bucket string) {
	if err := s.st.ClearAuthFailure(ctx, bucket, kind); err != nil {
		s.log.Error("clear auth failure", "error", "store")
	}
}
