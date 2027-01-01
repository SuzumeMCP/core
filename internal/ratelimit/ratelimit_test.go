package ratelimit

import (
	"testing"
	"time"
)

func TestLimiterSlidingWindow(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }
	l := New(2, 10*time.Second, clock)

	if ok, _ := l.Allow("ip1"); !ok {
		t.Fatalf("1st Allow rejected")
	}
	if ok, _ := l.Allow("ip1"); !ok {
		t.Fatalf("2nd Allow rejected")
	}
	ok, retry := l.Allow("ip1")
	if ok {
		t.Fatalf("3rd Allow accepted, want limited")
	}
	if retry <= 0 || retry > 10*time.Second {
		t.Errorf("retryAfter = %v, want within (0, 10s]", retry)
	}
	// A different key is independent.
	if ok, _ := l.Allow("ip2"); !ok {
		t.Errorf("other key rejected")
	}
	// After the window slides past the first events, ip1 is allowed again.
	now = now.Add(10 * time.Second)
	if ok, _ := l.Allow("ip1"); !ok {
		t.Errorf("Allow after window elapsed rejected")
	}
}

func TestLimiterEdgeCases(t *testing.T) {
	var nilL *Limiter
	if ok, _ := nilL.Allow("x"); !ok {
		t.Errorf("nil limiter should allow")
	}
	zero := New(0, time.Second, nil)
	if ok, _ := zero.Allow("x"); ok {
		t.Errorf("limit 0 should reject")
	}
	l := New(1, time.Second, nil)
	if ok, _ := l.Allow("k"); !ok {
		t.Fatalf("first allow rejected")
	}
	l.Reset()
	if ok, _ := l.Allow("k"); !ok {
		t.Errorf("allow after Reset rejected")
	}
}

func TestBackoffDelay(t *testing.T) {
	cases := []struct {
		step int
		want time.Duration
	}{
		{-1, 60 * time.Second},
		{0, 60 * time.Second},
		{1, 120 * time.Second},
		{2, 240 * time.Second},
		{3, 480 * time.Second},
		{4, 900 * time.Second},
		{10, 900 * time.Second},
	}
	for _, c := range cases {
		if got := BackoffDelay(c.step); got != c.want {
			t.Errorf("BackoffDelay(%d) = %v, want %v", c.step, got, c.want)
		}
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	if got := RetryAfterSeconds(0); got != 0 {
		t.Errorf("RetryAfterSeconds(0) = %d, want 0", got)
	}
	if got := RetryAfterSeconds(-time.Second); got != 0 {
		t.Errorf("RetryAfterSeconds(-1s) = %d, want 0", got)
	}
	if got := RetryAfterSeconds(1 * time.Millisecond); got != 1 {
		t.Errorf("RetryAfterSeconds(1ms) = %d, want 1", got)
	}
	if got := RetryAfterSeconds(1500 * time.Millisecond); got != 2 {
		t.Errorf("RetryAfterSeconds(1.5s) = %d, want 2", got)
	}
}
