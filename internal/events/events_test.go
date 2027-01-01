package events

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

func newTestService(t *testing.T, retention func(context.Context) (int, int64)) (*Service, *store.Store, *platform.FakeClock) {
	t.Helper()
	ctx := context.Background()
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	st, err := store.Open(t.TempDir(), store.Options{Clock: clock})
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	svc, err := New(Options{Store: st, Clock: clock, Retention: retention})
	if err != nil {
		t.Fatalf("events.New: %v", err)
	}
	return svc, st, clock
}

// TestConcurrentPublishSeqNoGaps proves the acceptance criterion: 100
// concurrent writers allocate seq 1..100 with no gap and no duplicate because
// every seq comes from stream_state.last_seq + 1 inside one BEGIN IMMEDIATE
// transaction.
func TestConcurrentPublishSeqNoGaps(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestService(t, nil)
	const n = 100
	var wg sync.WaitGroup
	seqs := make(chan int64, n)
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ev, err := svc.Publish(ctx, PublishInput{
				Type:       TypeBoardUpdated,
				Visibility: Visibility{Board: true},
				Data:       map[string]any{"writer": i},
			})
			if err != nil {
				errs <- err
				return
			}
			seqs <- ev.Seq
		}(i)
	}
	wg.Wait()
	close(seqs)
	close(errs)
	for err := range errs {
		t.Fatalf("Publish: %v", err)
	}
	seen := map[int64]int{}
	for s := range seqs {
		seen[s]++
	}
	if len(seen) != n {
		t.Fatalf("unique seqs = %d, want %d", len(seen), n)
	}
	for s := 1; s <= n; s++ {
		if seen[int64(s)] != 1 {
			t.Fatalf("seq %d occurred %d times, want exactly once", s, seen[int64(s)])
		}
	}
	st, e := svc.State(ctx)
	if e != nil || st.LastSeq != n {
		t.Fatalf("state = %+v %v, want last_seq %d", st, e, n)
	}
}

func TestQueryAfterLimitHasMoreNextSeqAndVisibility(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestService(t, nil)
	for i := 0; i < 5; i++ {
		ev, err := svc.Publish(ctx, PublishInput{
			Type:       TypeBoardUpdated,
			Visibility: Visibility{Board: true},
			Data:       map[string]any{"i": i},
		})
		if err != nil {
			t.Fatalf("Publish: %v", err)
		}
		if ev.Seq != int64(i+1) {
			t.Fatalf("seq = %d, want %d", ev.Seq, i+1)
		}
		if ev.CreatedAt != "2026-12-29T05:40:00Z" && ev.CreatedAt == "" {
			t.Fatalf("created_at missing: %+v", ev)
		}
	}
	// A principal-scoped event visible only to ai_a.
	if _, err := svc.Publish(ctx, PublishInput{
		Type:       TypeMailReceived,
		Visibility: Visibility{Principals: []string{"ai_a"}},
		Data:       map[string]any{"mail_id": "mail_1"},
	}); err != nil {
		t.Fatalf("Publish mail: %v", err)
	}

	res, e := svc.Query(ctx, QueryInput{PrincipalID: "ai_x", After: 0, Limit: 2})
	if e != nil {
		t.Fatalf("Query: %v", e)
	}
	if len(res.Events) != 2 || res.Events[0].Seq != 1 || res.Events[1].Seq != 2 || !res.HasMore || res.NextSeq != 2 {
		t.Fatalf("page 1 = %+v", res)
	}
	res, e = svc.Query(ctx, QueryInput{PrincipalID: "ai_x", After: res.NextSeq, Limit: 2})
	if e != nil {
		t.Fatalf("Query: %v", e)
	}
	if len(res.Events) != 2 || res.Events[0].Seq != 3 || res.Events[1].Seq != 4 || !res.HasMore || res.NextSeq != 4 {
		t.Fatalf("page 2 = %+v", res)
	}
	res, e = svc.Query(ctx, QueryInput{PrincipalID: "ai_x", After: res.NextSeq, Limit: 2})
	if e != nil {
		t.Fatalf("Query: %v", e)
	}
	// Event 5 is visible; event 6 (ai_a only) is not: one visible event, the
	// cursor is at 5.
	if len(res.Events) != 1 || res.Events[0].Seq != 5 || res.HasMore || res.NextSeq != 5 {
		t.Fatalf("page 3 = %+v", res)
	}
	// Re-polling from 5 skips the invisible event 6 and advances next_seq to 6.
	res, e = svc.Query(ctx, QueryInput{PrincipalID: "ai_x", After: 5, Limit: 2})
	if e != nil || len(res.Events) != 0 || res.NextSeq != 6 || res.HasMore {
		t.Fatalf("re-poll page = %+v %v", res, e)
	}
	// ai_a sees event 6.
	res, _ = svc.Query(ctx, QueryInput{PrincipalID: "ai_a", After: 5, Limit: 10})
	if len(res.Events) != 1 || res.Events[0].Seq != 6 || res.NextSeq != 6 {
		t.Fatalf("ai_a page = %+v", res)
	}
	// AllVisibility (Console) sees everything.
	res, _ = svc.Query(ctx, QueryInput{AllVisibility: true, After: 0, Limit: 10})
	if len(res.Events) != 6 {
		t.Fatalf("all visibility = %d events, want 6", len(res.Events))
	}
	// Invalid limit and negative after are AP_REQ101.
	if _, e := svc.Query(ctx, QueryInput{After: 0, Limit: 999}); e == nil || e.Code != "AP_REQ101" {
		t.Fatalf("bad limit error = %v, want AP_REQ101", e)
	}
	if _, e := svc.Query(ctx, QueryInput{After: -1}); e == nil || e.Code != "AP_REQ101" {
		t.Fatalf("bad after error = %v, want AP_REQ101", e)
	}
}

func TestResyncOnRetentionAndEpochMismatch(t *testing.T) {
	ctx := context.Background()
	svc, _, clock := newTestService(t, func(context.Context) (int, int64) { return 3, 3600 })
	for i := 0; i < 10; i++ {
		if _, err := svc.Publish(ctx, PublishInput{
			Type: TypeBoardUpdated, Visibility: Visibility{Board: true}, Data: map[string]any{"i": i},
		}); err != nil {
			t.Fatalf("Publish: %v", err)
		}
	}
	st, e := svc.State(ctx)
	if e != nil {
		t.Fatalf("State: %v", e)
	}
	epoch := st.StreamEpoch
	if epoch == "" {
		t.Fatalf("stream_epoch is empty")
	}

	// Retention: keep only the newest 3 events (8, 9, 10).
	pr, e := svc.Prune(ctx)
	if e != nil {
		t.Fatalf("Prune: %v", e)
	}
	if pr.Deleted != 7 || pr.MinRetainedSeq != 7 || pr.StreamEpoch != epoch {
		t.Fatalf("prune = %+v, want deleted 7 min_retained 7 epoch %s", pr, epoch)
	}
	// after older than the retention window -> resync_required.
	res, e := svc.Query(ctx, QueryInput{After: 5, Limit: 10})
	if e != nil {
		t.Fatalf("Query: %v", e)
	}
	if !res.ResyncRequired || len(res.Events) != 0 || res.StreamEpoch != epoch {
		t.Fatalf("after=5 = %+v, want resync_required", res)
	}
	// after == min_retained_seq (7) is still contiguous (8..10).
	res, e = svc.Query(ctx, QueryInput{After: 7, Limit: 10})
	if e != nil {
		t.Fatalf("Query: %v", e)
	}
	if res.ResyncRequired || len(res.Events) != 3 || res.Events[0].Seq != 8 || res.NextSeq != 10 {
		t.Fatalf("after=7 = %+v", res)
	}
	// Epoch mismatch -> resync_required.
	res, e = svc.Query(ctx, QueryInput{After: 10, StreamEpoch: "ep_OLD", Limit: 10})
	if e != nil {
		t.Fatalf("Query: %v", e)
	}
	if !res.ResyncRequired {
		t.Fatalf("epoch mismatch = %+v, want resync_required", res)
	}
	// Matching epoch is fine.
	res, _ = svc.Query(ctx, QueryInput{After: 10, StreamEpoch: epoch, Limit: 10})
	if res.ResyncRequired || len(res.Events) != 0 || res.NextSeq != 10 {
		t.Fatalf("matching epoch = %+v", res)
	}

	// Age-based retention expires everything -> epoch rotates.
	clock.Advance(2 * time.Hour)
	pr, e = svc.Prune(ctx)
	if e != nil {
		t.Fatalf("Prune age: %v", e)
	}
	if pr.Deleted != 3 || pr.StreamEpoch == epoch {
		t.Fatalf("age prune = %+v, want deleted 3 and rotated epoch", pr)
	}
	res, _ = svc.Query(ctx, QueryInput{After: 10, StreamEpoch: epoch, Limit: 10})
	if !res.ResyncRequired || res.StreamEpoch != pr.StreamEpoch {
		t.Fatalf("old epoch after rotation = %+v", res)
	}
}

func TestLongPollWakesOnNewEventAndTimesOutEmpty(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestService(t, nil)
	// Seed one event so the stream state exists.
	if _, err := svc.Publish(ctx, PublishInput{Type: TypeBoardUpdated, Visibility: Visibility{Board: true}, Data: map[string]any{"n": 0}}); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	// 1) No new event: wait budget elapses -> empty 200-equivalent page.
	start := time.Now()
	res, e := svc.Query(ctx, QueryInput{PrincipalID: "ai_p", After: 1, Wait: 120 * time.Millisecond})
	elapsed := time.Since(start)
	if e != nil {
		t.Fatalf("Query wait: %v", e)
	}
	if len(res.Events) != 0 || res.HasMore || res.ResyncRequired || res.NextSeq != 1 {
		t.Fatalf("timed-out page = %+v", res)
	}
	if elapsed < 100*time.Millisecond {
		t.Fatalf("long-poll returned after %v, want >= wait", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("long-poll took %v, want ~wait", elapsed)
	}

	// 2) New event arrives during the wait -> returns immediately.
	done := make(chan *QueryResult, 1)
	errc := make(chan error, 1)
	go func() {
		r, qe := svc.Query(ctx, QueryInput{PrincipalID: "ai_p", After: 1, Wait: 5 * time.Second})
		if qe != nil {
			errc <- qe
			return
		}
		done <- r
	}()
	time.Sleep(60 * time.Millisecond)
	pubAt := time.Now()
	if _, err := svc.Publish(ctx, PublishInput{
		Type: TypeMailReceived, Visibility: Visibility{Principals: []string{"ai_p"}}, Data: map[string]any{"mail_id": "mail_x"},
	}); err != nil {
		t.Fatalf("Publish during wait: %v", err)
	}
	select {
	case err := <-errc:
		t.Fatalf("long-poll error: %v", err)
	case r := <-done:
		if len(r.Events) != 1 || r.Events[0].Seq != 2 || r.NextSeq != 2 {
			t.Fatalf("woken page = %+v", r)
		}
		if waited := time.Since(pubAt); waited > time.Second {
			t.Fatalf("wake latency %v, want immediate", waited)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("long-poll did not wake on the new event")
	}

	// 3) Wait is capped at MaxWaitSec: an oversized wait with an event already
	// available returns immediately with that event.
	if _, err := svc.Publish(ctx, PublishInput{Type: TypeBoardUpdated, Visibility: Visibility{Board: true}, Data: map[string]any{"n": 3}}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	res, e = svc.Query(ctx, QueryInput{PrincipalID: "ai_p", After: 2, Wait: 120 * time.Second, Limit: 1})
	if e != nil || res == nil || len(res.Events) != 1 || res.Events[0].Seq != 3 {
		t.Fatalf("cap query = %+v %v", res, e)
	}
}

func TestHubChallengeSingleUseAndExpiry(t *testing.T) {
	clock := platform.NewFakeClock(time.Unix(1798513200, 0).UTC())
	h := newHub(clock, nil)
	c1 := h.IssueChallenge()
	if c1 == "" {
		t.Fatalf("IssueChallenge returned empty")
	}
	if !h.VerifyChallenge(c1) {
		t.Fatalf("fresh challenge rejected")
	}
	if h.VerifyChallenge(c1) {
		t.Fatalf("challenge accepted twice")
	}
	if h.VerifyChallenge("") || h.VerifyChallenge("ssec_bogus") {
		t.Fatalf("bogus challenge accepted")
	}
	c2 := h.IssueChallenge()
	clock.Advance(time.Duration(ChallengeTTLSec+1) * time.Second)
	if h.VerifyChallenge(c2) {
		t.Fatalf("expired challenge accepted")
	}
}

func TestStreamStateCreatedLazilyWithEpoch(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newTestService(t, nil)
	st, e := svc.State(ctx)
	if e != nil {
		t.Fatalf("State: %v", e)
	}
	if len(st.StreamEpoch) < 6 || st.StreamEpoch[:3] != "ep_" {
		t.Fatalf("stream_epoch = %q, want ep_ + ULID", st.StreamEpoch)
	}
	res, e := svc.Query(ctx, QueryInput{After: 0})
	if e != nil || len(res.Events) != 0 || res.ResyncRequired || res.NextSeq != 0 || res.StreamEpoch != st.StreamEpoch {
		t.Fatalf("empty stream page = %+v %v", res, e)
	}
}
