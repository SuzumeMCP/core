package ratelimit

import (
	"sync"
	"time"
)

// Graded backoff bounds (docs/suzumemcp-spec-oauth-and-files.md §1: 5 failures
// -> 60s, doubling, capped at 15 minutes; automatic release on time passing).
const (
	BaseBackoff    = 60 * time.Second
	MaxBackoff     = 15 * time.Minute
	MaxBackoffStep = 8 // 60s << 8 = 256min, capped to MaxBackoff well before
)

// BackoffDelay returns the lockout duration after the given failure count
// step: step 0 → 60s, step 1 → 120s, step 2 → 240s, ... capped at 15 minutes.
// Negative steps behave like step 0.
func BackoffDelay(step int) time.Duration {
	if step < 0 {
		step = 0
	}
	if step > MaxBackoffStep {
		step = MaxBackoffStep
	}
	d := BaseBackoff
	for i := 0; i < step; i++ {
		if d >= MaxBackoff {
			return MaxBackoff
		}
		d *= 2
	}
	if d > MaxBackoff {
		d = MaxBackoff
	}
	return d
}

// RetryAfterSeconds converts a wait duration into the integer Retry-After
// header value: rounded up to whole seconds, at least 1 when d > 0, and 0
// when d <= 0.
func RetryAfterSeconds(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	secs := (d + time.Second - 1) / time.Second
	if secs < 1 {
		secs = 1
	}
	if secs > maxRetryAfterSec {
		secs = maxRetryAfterSec
	}
	return int(secs)
}

// maxRetryAfterSec bounds the Retry-After header value (1 day) so the int
// conversion in RetryAfterSeconds is always in range on every platform.
const maxRetryAfterSec = 24 * 60 * 60

// Limiter is a per-key sliding-window rate limiter: at most limit accepted
// events per key inside any rolling window of length window.
//
// The zero value is not usable; construct one with New. A nil *Limiter allows
// everything (useful as a disabled limiter).
type Limiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	now     func() time.Time
	hits    map[string][]time.Time
	maxKeys int
}

// defaultMaxKeys bounds the number of tracked keys so an attacker cycling
// keys cannot grow the map without bound.
const defaultMaxKeys = 4096

// New returns a Limiter allowing limit events per window for each key.
// limit <= 0 or window <= 0 yields a limiter that rejects everything; a nil
// now defaults to time.Now.
func New(limit int, window time.Duration, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		limit:   limit,
		window:  window,
		now:     now,
		hits:    make(map[string][]time.Time),
		maxKeys: defaultMaxKeys,
	}
}

// Allow records one event for key when fewer than limit events happened in
// the last window. When the limit is reached it returns allowed=false and
// retryAfter, the time until the oldest recorded event leaves the window.
func (l *Limiter) Allow(key string) (allowed bool, retryAfter time.Duration) {
	if l == nil {
		return true, 0
	}
	if l.limit <= 0 || l.window <= 0 {
		return false, l.window
	}
	now := l.now()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.hits) > l.maxKeys {
		l.evictLocked(cutoff)
	}
	events := l.hits[key]
	// Drop timestamps that left the window (events are in arrival order).
	drop := 0
	for drop < len(events) && !events[drop].After(cutoff) {
		drop++
	}
	if drop > 0 {
		events = append(events[:0], events[drop:]...)
	}
	if len(events) >= l.limit {
		l.hits[key] = events
		wait := events[len(events)-l.limit].Add(l.window).Sub(now)
		if wait < 0 {
			wait = 0
		}
		return false, wait
	}
	events = append(events, now)
	l.hits[key] = events
	return true, 0
}

// evictLocked drops keys whose newest event has left the window.
func (l *Limiter) evictLocked(cutoff time.Time) {
	for k, events := range l.hits {
		if len(events) == 0 || !events[len(events)-1].After(cutoff) {
			delete(l.hits, k)
		}
	}
}

// Reset forgets all recorded events (used by tests and administrative resets).
func (l *Limiter) Reset() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hits = make(map[string][]time.Time)
}
