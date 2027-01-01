package events

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/platform"
	"github.com/SuzumeMCP/server/internal/store"
)

// Retention defaults used when no settings provider is wired.
const (
	// DefaultRetentionMaxCount is the default events retention count
	// (settings.events_retention.max_count).
	DefaultRetentionMaxCount = 10000
	// DefaultRetentionMaxAgeSec is the default events retention age in seconds
	// (settings.events_retention.max_age_sec, 7 days).
	DefaultRetentionMaxAgeSec int64 = 7 * 86400
)

// Options configures New.
type Options struct {
	Store *store.Store
	Clock platform.Clock
	// IDGen overrides the ULID generator used for stream_epoch ids.
	IDGen *platform.Generator
	// Logger is the redacted operational logger (may be nil).
	Logger *slog.Logger
	// Retention, when non-nil, returns the current retention window from the
	// runtime settings document: maxCount events and maxAgeSec seconds.
	Retention func(ctx context.Context) (maxCount int, maxAgeSec int64)
}

// Service is the L2 event registry. It is safe for concurrent use.
type Service struct {
	st    *store.Store
	clock platform.Clock
	gen   *platform.Generator
	log   *slog.Logger
	hub   *Hub

	retention func(ctx context.Context) (int, int64)

	// waitMu guards waitCh, the broadcast channel long-poll waiters select on.
	// It is closed and replaced whenever an event becomes durable.
	waitMu sync.Mutex
	waitCh chan struct{}

	pruneMu   sync.Mutex
	lastPrune int64
}

// New validates opts and builds the event service.
func New(opts Options) (*Service, error) {
	if opts.Store == nil {
		return nil, errors.New("CO_CFG101").WithDetail("events: store is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = platform.RealClock{}
	}
	gen := opts.IDGen
	if gen == nil {
		gen = platform.NewGenerator(clock)
	}
	s := &Service{
		st:        opts.Store,
		clock:     clock,
		gen:       gen,
		log:       opts.Logger,
		retention: opts.Retention,
		waitCh:    make(chan struct{}),
	}
	s.hub = newHub(clock, s.waitCh)
	return s, nil
}

// Hub returns the Console SSE hub (reconnect challenges and broadcast wakeups).
func (s *Service) Hub() *Hub { return s.hub }

func (s *Service) nowUnix() int64 { return s.clock.Now().Unix() }

func evErr(code, detail string) *errors.Error { return errors.New(code).WithDetail(detail) }

func internalErr(detail string) *errors.Error { return errors.New("SV_SYS902").WithDetail(detail) }

// broadcast wakes every long-poll and SSE waiter.
func (s *Service) broadcast() {
	s.waitMu.Lock()
	close(s.waitCh)
	s.waitCh = make(chan struct{})
	ch := s.waitCh
	s.waitMu.Unlock()
	s.hub.wake(ch)
}

// waitChannel returns the current broadcast channel. Callers take it before
// querying so an event committed between the query and the wait is not missed.
func (s *Service) waitChannel() <-chan struct{} {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	return s.waitCh
}

// State returns the single stream_state row, creating it (with a fresh
// stream_epoch) on first use.
func (s *Service) State(ctx context.Context) (*State, *errors.Error) {
	st, found, err := s.readState(ctx)
	if err != nil {
		return nil, internalErr("event stream state could not be read")
	}
	if found {
		return st, nil
	}
	ensured, gerr := s.ensureState(ctx)
	if gerr != nil {
		return nil, gerr
	}
	return ensured, nil
}

func (s *Service) readState(ctx context.Context) (*State, bool, error) {
	var st State
	var found bool
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		var rerr error
		found, rerr = rx.QueryRow(ctx, sqlStateSelect, nil, &st.StreamEpoch, &st.MinRetainedSeq, &st.LastSeq, &st.UpdatedAt)
		return rerr
	})
	if err != nil {
		return nil, false, err
	}
	if !found {
		return nil, false, nil
	}
	return &st, true, nil
}

// ensureState inserts the stream_state row when absent and returns the stored
// state. Concurrent first calls converge on the row inserted by the winner.
func (s *Service) ensureState(ctx context.Context) (*State, *errors.Error) {
	var out State
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		found, rerr := tx.QueryRow(ctx, sqlStateSelect, nil, &out.StreamEpoch, &out.MinRetainedSeq, &out.LastSeq, &out.UpdatedAt)
		if rerr != nil {
			return rerr
		}
		if found {
			return nil
		}
		epoch, gerr := s.gen.New(platform.PrefixStreamEpoch)
		if gerr != nil {
			return gerr
		}
		now := s.nowUnix()
		if _, eerr := tx.Exec(ctx, sqlStateInsert, epoch, now); eerr != nil {
			return eerr
		}
		out = State{StreamEpoch: epoch, MinRetainedSeq: 0, LastSeq: 0, UpdatedAt: now}
		return nil
	})
	if err != nil {
		return nil, internalErr("event stream state could not be initialised")
	}
	return &out, nil
}

// PublishTx appends one event inside the caller's write transaction. seq is
// allocated from stream_state.last_seq + 1 in that same transaction (the
// single-writer invariant that prevents gaps and duplicates). Waiters are
// woken through DomainTx.AfterCommit only once the transaction has committed.
func (s *Service) PublishTx(ctx context.Context, tx *store.DomainTx, in PublishInput) (*Event, error) {
	if tx == nil {
		return nil, evErr("SV_SYS902", "events: nil transaction")
	}
	if !ValidType(in.Type) {
		return nil, evErr("SV_REQ102", "events: unknown event type")
	}
	payload, err := json.Marshal(in.Data)
	if err != nil || len(payload) == 0 || string(payload) == "null" {
		return nil, evErr("SV_REQ102", "events: event data cannot be encoded")
	}
	vis, err := json.Marshal(in.Visibility)
	if err != nil {
		return nil, evErr("SV_REQ102", "events: event visibility cannot be encoded")
	}
	now := s.nowUnix()
	var st State
	found, qerr := tx.QueryRow(ctx, sqlStateSelect, nil, &st.StreamEpoch, &st.MinRetainedSeq, &st.LastSeq, &st.UpdatedAt)
	if qerr != nil {
		return nil, qerr
	}
	if !found {
		epoch, gerr := s.gen.New(platform.PrefixStreamEpoch)
		if gerr != nil {
			return nil, gerr
		}
		if _, ierr := tx.Exec(ctx, sqlStateInsert, epoch, now); ierr != nil {
			return nil, ierr
		}
		st = State{StreamEpoch: epoch, UpdatedAt: now}
	}
	seq := st.LastSeq + 1
	if _, ierr := tx.Exec(ctx, sqlEventInsert, seq, st.StreamEpoch, in.Type, string(vis), string(payload), now); ierr != nil {
		return nil, ierr
	}
	if _, uerr := tx.Exec(ctx, sqlStateBumpLastSeq, seq, now); uerr != nil {
		return nil, uerr
	}
	tx.AfterCommit(s.broadcast)
	ev := &Event{
		Seq:         seq,
		StreamEpoch: st.StreamEpoch,
		Type:        in.Type,
		CreatedAt:   time.Unix(now, 0).UTC().Format(time.RFC3339),
		Data:        json.RawMessage(payload),
	}
	return ev, nil
}

// Publish appends one event in its own transaction.
func (s *Service) Publish(ctx context.Context, in PublishInput) (*Event, error) {
	var ev *Event
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		var perr error
		ev, perr = s.PublishTx(ctx, tx, in)
		return perr
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, evErr("SV_SYS902", "events: publish failed")
	}
	return ev, nil
}

// Query returns the differential page after QueryInput.After. When the cursor
// is older than the retention window (After < min_retained_seq) or the stream
// epoch differs, the result is resync_required: true with no events. When no
// events are available and Wait > 0 it waits until a new event commits or the
// wait budget elapses; the elapsed case is a normal empty page.
func (s *Service) Query(ctx context.Context, in QueryInput) (*QueryResult, *errors.Error) {
	if in.After < 0 {
		return nil, evErr("AP_REQ101", "after must be a non-negative integer")
	}
	limit := in.Limit
	if limit == 0 {
		limit = DefaultLimit
	}
	if limit < 1 || limit > MaxLimit {
		return nil, evErr("AP_REQ101", "limit must be an integer 1..200")
	}
	if len(in.StreamEpoch) > 128 {
		return nil, evErr("AP_REQ101", "stream_epoch is too long")
	}
	wait := in.Wait
	if wait < 0 {
		wait = 0
	}
	if maxWait := time.Duration(MaxWaitSec) * time.Second; wait > maxWait {
		wait = maxWait
	}

	st, e := s.State(ctx)
	if e != nil {
		return nil, e
	}
	if resync(st, in) {
		return &QueryResult{Events: []Event{}, HasMore: false, NextSeq: st.LastSeq, ResyncRequired: true, StreamEpoch: st.StreamEpoch}, nil
	}

	deadline := time.NewTimer(wait)
	if wait <= 0 {
		deadline.Stop()
	} else {
		defer deadline.Stop()
	}
	for {
		// Take the wake channel before reading so an event that commits while
		// we read closes the channel and the wait returns immediately.
		var wake <-chan struct{}
		if wait > 0 {
			wake = s.waitChannel()
		}
		res, cursorNext, qe := s.fetch(ctx, in, limit)
		if qe != nil {
			return nil, qe
		}
		if len(res.Events) > 0 || res.HasMore || res.ResyncRequired || wait <= 0 {
			s.touchCursor(ctx, in.PrincipalID, cursorNext, res.StreamEpoch)
			return res, nil
		}
		select {
		case <-wake:
			// Re-check the epoch/retention: a prune may have rotated it.
			st2, e2 := s.State(ctx)
			if e2 != nil {
				return nil, e2
			}
			if resync(st2, in) {
				return &QueryResult{Events: []Event{}, HasMore: false, NextSeq: st2.LastSeq, ResyncRequired: true, StreamEpoch: st2.StreamEpoch}, nil
			}
			continue
		case <-deadline.C:
			res.StreamEpoch = st.StreamEpoch
			return res, nil
		case <-ctx.Done():
			return &QueryResult{Events: []Event{}, HasMore: false, NextSeq: in.After, ResyncRequired: false, StreamEpoch: st.StreamEpoch}, nil
		}
	}
}

// resync reports whether the cursor can no longer be continued from After.
func resync(st *State, in QueryInput) bool {
	if st == nil {
		return false
	}
	if in.StreamEpoch != "" && in.StreamEpoch != st.StreamEpoch {
		return true
	}
	return in.After < st.MinRetainedSeq
}

// fetch reads up to limit visible events after in.After. It also returns the
// cursor the next call should use (next_seq).
func (s *Service) fetch(ctx context.Context, in QueryInput, limit int) (*QueryResult, int64, *errors.Error) {
	st, e := s.State(ctx)
	if e != nil {
		return nil, 0, e
	}
	visible := make([]Event, 0, limit)
	cursor := in.After
	maxSeen := in.After
	hasMore := false
	batch := limit + 1

	readErr := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		for {
			rows, err := collectRows(ctx, rx, cursor, batch)
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				break
			}
			for _, r := range rows {
				if r.Seq > maxSeen {
					maxSeen = r.Seq
				}
				cursor = r.Seq
				if in.AllVisibility || r.Visibility.VisibleFor(in.PrincipalID) {
					if len(visible) == limit {
						hasMore = true
						break
					}
					visible = append(visible, r.Event)
				}
			}
			if hasMore || len(rows) < batch {
				break
			}
		}
		return nil
	})
	if readErr != nil {
		return nil, 0, internalErr("events could not be read")
	}
	next := in.After
	if len(visible) > 0 {
		next = visible[len(visible)-1].Seq
	} else if maxSeen > next {
		next = maxSeen
	}
	return &QueryResult{
		Events:         visible,
		HasMore:        hasMore,
		NextSeq:        next,
		ResyncRequired: false,
		StreamEpoch:    st.StreamEpoch,
	}, next, nil
}

func collectRows(ctx context.Context, rx *store.DomainRead, after int64, n int) ([]Record, error) {
	out := make([]Record, 0, n)
	err := rx.Query(ctx, sqlEventsAfter, []any{after, n}, func(scan func(dest ...any) error) error {
		var r Record
		var visJSON string
		var payload string
		var created int64
		if err := scan(&r.Seq, &r.StreamEpoch, &r.Type, &visJSON, &payload, &created); err != nil {
			return err
		}
		r.CreatedAt = time.Unix(created, 0).UTC().Format(time.RFC3339)
		r.Data = json.RawMessage(payload)
		if visJSON != "" {
			_ = json.Unmarshal([]byte(visJSON), &r.Visibility)
		}
		out = append(out, r)
		return nil
	})
	return out, err
}

// touchCursor records the last served seq in event_cursors (best effort).
func (s *Service) touchCursor(ctx context.Context, principalID string, nextSeq int64, epoch string) {
	if principalID == "" || nextSeq <= 0 {
		return
	}
	bg := context.WithoutCancel(ctx)
	_ = s.st.WithDomainTx(bg, func(tx *store.DomainTx) error {
		_, err := tx.Exec(bg, sqlCursorUpsert, principalID, nextSeq, epoch)
		return err
	})
}

// Cursor returns the stored cursor of principalID (0, "", false when none).
func (s *Service) Cursor(ctx context.Context, principalID string) (int64, string, bool, error) {
	var last int64
	var epoch string
	var found bool
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		var qerr error
		found, qerr = rx.QueryRow(ctx, sqlCursorSelect, []any{principalID}, &last, &epoch)
		return qerr
	})
	return last, epoch, found, err
}

// Count returns the number of retained events (all types).
func (s *Service) Count(ctx context.Context) (int64, error) {
	var n int64
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		var qerr error
		_, qerr = rx.QueryRow(ctx, sqlCountEvents, nil, &n)
		return qerr
	})
	return n, err
}

// Backlog returns the events after After for a trusted caller (Console admin,
// no visibility filtering), used by the SSE handler. It never waits.
func (s *Service) Backlog(ctx context.Context, after int64, limit int) (*QueryResult, *errors.Error) {
	return s.Query(ctx, QueryInput{AllVisibility: true, After: after, Limit: limit})
}

// retentionWindow resolves the active retention window.
func (s *Service) retentionWindow(ctx context.Context) (int, int64) {
	if s.retention != nil {
		count, age := s.retention(ctx)
		if count < 0 {
			count = 0
		}
		if age < 0 {
			age = 0
		}
		if count > 0 || age > 0 {
			return count, age
		}
	}
	return DefaultRetentionMaxCount, DefaultRetentionMaxAgeSec
}

// Prune deletes events outside the retention window and raises
// min_retained_seq to the highest deleted seq. When no event remains the
// stream_epoch is rotated and every old cursor requires a resync.
func (s *Service) Prune(ctx context.Context) (*PruneResult, *errors.Error) {
	maxCount, maxAgeSec := s.retentionWindow(ctx)
	now := s.nowUnix()
	var out PruneResult
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		var st State
		found, rerr := tx.QueryRow(ctx, sqlStateSelect, nil, &st.StreamEpoch, &st.MinRetainedSeq, &st.LastSeq, &st.UpdatedAt)
		if rerr != nil {
			return rerr
		}
		if !found {
			out.StreamEpoch = ""
			return nil
		}
		var countLimit int64 // delete events with seq < countLimit (0 = no count prune)
		if maxCount > 0 {
			var boundary int64
			has, berr := tx.QueryRow(ctx, sqlRetentionBoundary, []any{maxCount - 1}, &boundary)
			if berr != nil {
				return berr
			}
			if has {
				countLimit = boundary
			}
		}
		var ageLimit int64 // delete events with created_at < ageLimit (0 = no age prune)
		if maxAgeSec > 0 {
			ageLimit = now - maxAgeSec
		}
		if countLimit <= 0 && ageLimit <= 0 {
			out = PruneResult{MinRetainedSeq: st.MinRetainedSeq, StreamEpoch: st.StreamEpoch}
			return nil
		}
		var maxDeleted int64
		_, merr := tx.QueryRow(ctx, sqlPruneMaxSeq, []any{countLimit, countLimit, ageLimit, ageLimit}, &maxDeleted)
		if merr != nil {
			return merr
		}
		if maxDeleted == 0 {
			out = PruneResult{MinRetainedSeq: st.MinRetainedSeq, StreamEpoch: st.StreamEpoch}
			return nil
		}
		deleted, derr := tx.Exec(ctx, sqlPruneDelete, countLimit, countLimit, ageLimit, ageLimit)
		if derr != nil {
			return derr
		}
		var remaining int64
		if _, cerr := tx.QueryRow(ctx, sqlCountEvents, nil, &remaining); cerr != nil {
			return cerr
		}
		minRet := st.MinRetainedSeq
		if maxDeleted > minRet {
			minRet = maxDeleted
		}
		epoch := st.StreamEpoch
		if remaining == 0 && st.LastSeq > 0 {
			// The retention window expired in full: rotate the epoch so old
			// cursors resync against the new stream.
			epoch, _ = s.gen.New(platform.PrefixStreamEpoch)
			minRet = st.LastSeq
			if _, uerr := tx.Exec(ctx, sqlStateRotate, epoch, minRet, now); uerr != nil {
				return uerr
			}
		} else if _, uerr := tx.Exec(ctx, sqlStateSetMinRetained, minRet, now); uerr != nil {
			return uerr
		}
		tx.AfterCommit(s.broadcast)
		out = PruneResult{Deleted: deleted, MinRetainedSeq: minRet, StreamEpoch: epoch}
		return nil
	})
	if err != nil {
		return nil, internalErr("event retention prune failed")
	}
	return &out, nil
}

// RotateEpoch issues a new stream_epoch and makes every older cursor resync.
func (s *Service) RotateEpoch(ctx context.Context) (string, *errors.Error) {
	st, e := s.State(ctx)
	if e != nil {
		return "", e
	}
	epoch, gerr := s.gen.New(platform.PrefixStreamEpoch)
	if gerr != nil {
		return "", internalErr("stream epoch could not be generated")
	}
	now := s.nowUnix()
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		_, uerr := tx.Exec(ctx, sqlStateRotate, epoch, st.LastSeq, now)
		return uerr
	})
	if err != nil {
		return "", internalErr("stream epoch could not be rotated")
	}
	s.broadcast()
	return epoch, nil
}

// EventsOfType returns every retained event of one type ordered by seq.
func (s *Service) EventsOfType(ctx context.Context, typ string, limit int) ([]Event, error) {
	if !ValidType(typ) {
		return nil, evErr("SV_REQ102", "unknown event type")
	}
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	out := []Event{}
	err := s.st.WithDomainRead(ctx, func(rx *store.DomainRead) error {
		return rx.Query(ctx, sqlEventsByType, []any{typ}, func(scan func(dest ...any) error) error {
			var ev Event
			var visJSON, payload string
			var created int64
			if err := scan(&ev.Seq, &ev.StreamEpoch, &ev.Type, &visJSON, &payload, &created); err != nil {
				return err
			}
			ev.CreatedAt = time.Unix(created, 0).UTC().Format(time.RFC3339)
			ev.Data = json.RawMessage(payload)
			out = append(out, ev)
			return nil
		})
	})
	if err != nil {
		return nil, internalErr("events could not be read")
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
