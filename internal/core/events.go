package core

import (
	"context"
	"time"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/events"
)

// PR-14 event use cases. EventsPage is the single differential event function
// shared by GET /api/v0/events, the Console SSE stream and (PR-16) the MCP
// briefing(after=...) tool: the JSON document and cursor semantics
// (events / has_more / next_seq / resync_required / stream_epoch) are
// identical across every surface.

// EventsParams is an entry-neutral event page request.
type EventsParams struct {
	PrincipalID   string
	After         int64
	StreamEpoch   string
	Limit         int
	Wait          time.Duration
	AllVisibility bool
}

func (a *App) requireEvents() *errors.Error {
	if a.events == nil {
		return notWired("events service")
	}
	return nil
}

// EventsPage returns the differential event page. With Wait > 0 it long-polls
// until a new visible event commits or the wait budget elapses.
func (a *App) EventsPage(ctx context.Context, p EventsParams) (*events.QueryResult, *errors.Error) {
	if e := a.requireEvents(); e != nil {
		return nil, e
	}
	return a.events.Query(ctx, events.QueryInput{
		PrincipalID:   p.PrincipalID,
		After:         p.After,
		StreamEpoch:   p.StreamEpoch,
		Limit:         p.Limit,
		Wait:          p.Wait,
		AllVisibility: p.AllVisibility,
	})
}

// EventsState returns the current stream state (stream_epoch / min_retained_seq
// / last_seq).
func (a *App) EventsState(ctx context.Context) (*events.State, *errors.Error) {
	if e := a.requireEvents(); e != nil {
		return nil, e
	}
	return a.events.State(ctx)
}

// EventsHub returns the Console SSE hub (nil when events is not wired).
func (a *App) EventsHub() *events.Hub {
	if a.events == nil {
		return nil
	}
	return a.events.Hub()
}

// PruneEvents applies the retention window (settings.events_retention) and
// raises min_retained_seq.
func (a *App) PruneEvents(ctx context.Context) (*events.PruneResult, *errors.Error) {
	if e := a.requireEvents(); e != nil {
		return nil, e
	}
	return a.events.Prune(ctx)
}
