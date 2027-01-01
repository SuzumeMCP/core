package events

import (
	"crypto/rand"
	"encoding/hex"
	"sync"

	"github.com/SuzumeMCP/server/internal/platform"
)

// SSE reconnect challenge parameters.
const (
	// ChallengeTTLSec is how long an SSE reconnect challenge stays valid.
	ChallengeTTLSec int64 = 60
	// maxChallenges bounds the in-memory challenge table (fail-closed: new
	// challenges are refused when the table is full of unexpired entries).
	maxChallenges = 1024
)

// Hub is the Console SSE hub: it broadcasts wakeups to every open SSE stream
// and issues / verifies single-use reconnect challenges (CO_SSE201 on a
// mismatched, reused or expired challenge). WebSocket is not part of the hub.
type Hub struct {
	clock platform.Clock

	mu         sync.Mutex
	waiters    map[chan struct{}]struct{}
	challenges map[string]int64 // token -> expiry (unix seconds)
}

func newHub(clock platform.Clock, _ chan struct{}) *Hub {
	if clock == nil {
		clock = platform.RealClock{}
	}
	return &Hub{
		clock:      clock,
		waiters:    map[chan struct{}]struct{}{},
		challenges: map[string]int64{},
	}
}

// Subscribe returns a channel that is closed on the next broadcast plus a
// cancel function that must be called when the subscriber stops listening.
func (h *Hub) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{})
	h.mu.Lock()
	h.waiters[ch] = struct{}{}
	h.mu.Unlock()
	cancel := func() {
		h.mu.Lock()
		if _, ok := h.waiters[ch]; ok {
			delete(h.waiters, ch)
			close(ch)
		}
		h.mu.Unlock()
	}
	return ch, cancel
}

// wellWake is invoked by Service.broadcast to close every waiter channel.
func (h *Hub) wake(_ chan struct{}) {
	h.mu.Lock()
	for ch := range h.waiters {
		delete(h.waiters, ch)
		close(ch)
	}
	h.mu.Unlock()
}

// IssueChallenge mints a new single-use reconnect challenge token.
func (h *Hub) IssueChallenge() string {
	now := h.clock.Now().Unix()
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return ""
	}
	token := "ssec_" + hex.EncodeToString(buf[:])
	h.mu.Lock()
	defer h.mu.Unlock()
	// Evict expired challenges first.
	for k, exp := range h.challenges {
		if exp <= now {
			delete(h.challenges, k)
		}
	}
	if len(h.challenges) >= maxChallenges {
		return ""
	}
	h.challenges[token] = now + ChallengeTTLSec
	return token
}

// VerifyChallenge consumes token. It returns false for an unknown, already
// used or expired challenge (the caller answers 401 CO_SSE201).
func (h *Hub) VerifyChallenge(token string) bool {
	if token == "" {
		return false
	}
	now := h.clock.Now().Unix()
	h.mu.Lock()
	defer h.mu.Unlock()
	exp, ok := h.challenges[token]
	if !ok {
		return false
	}
	delete(h.challenges, token) // single use, even when expired
	return exp > now
}
