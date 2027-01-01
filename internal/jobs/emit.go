package jobs

import (
	"context"

	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/store"
)

// PR-E3: job.finished / approval.resolved publication. Every terminal job
// transition and every approval resolution appends its event with
// events.Service.PublishTx inside the same store.DomainTx that changes the
// row, so the state change and the event commit or roll back together and the
// seq allocation of the event stream stays gap-free.

// EventPublisher appends one event inside the caller's write transaction.
// *events.Service satisfies it. jobs.New requires a publisher so a terminal
// transition can never commit without its job.finished event.
type EventPublisher interface {
	PublishTx(ctx context.Context, tx *store.DomainTx, in events.PublishInput) (*events.Event, error)
}

// terminalJobState reports whether s is a terminal jobs.state value
// (jobs.state CHECK: succeeded, failed, cancelled, expired, unknown).
func terminalJobState(s string) bool {
	switch s {
	case StateSucceeded, StateFailed, StateCancelled, StateExpired, StateUnknown:
		return true
	}
	return false
}

// publishJobFinished appends one job.finished event inside tx for a job that
// moved from prevState to j.State. It is a no-op unless the job actually
// entered a terminal state: an idempotent replay or a no-op touch of an
// already-terminal row (prevState == j.State) never emits a second event. A
// late result that replaces unknown with its real terminal state is a real
// transition and emits once for the new state.
//
// The payload is facts only: identifiers, the terminal state, result state and
// error code. Arguments, environment, output and result bodies never enter it.
func (s *Service) publishJobFinished(ctx context.Context, tx *store.DomainTx, j Job, prevState, actorType string) error {
	if s.events == nil || !terminalJobState(j.State) || prevState == j.State {
		return nil
	}
	data := events.JobFinishedData{
		EntityType: "job", EntityID: j.ID,
		JobID: j.ID, NodeID: j.NodeID, PrincipalID: j.PrincipalID, Operation: j.Operation,
		State: j.State, ResultState: j.ResultState, ErrorCode: j.ErrorCode, ApprovalID: j.ApprovalID,
		ActorType: actorType,
	}
	_, err := s.events.PublishTx(ctx, tx, events.PublishInput{
		Type:       events.TypeJobFinished,
		Visibility: events.PrincipalVisibility(j.PrincipalID),
		Data:       data,
	})
	return err
}

// publishApprovalResolved appends one approval.resolved event inside tx for an
// approval that moved from pending to status (approved, denied or expired).
// Callers invoke it only after the guarded UPDATE changed a row, so an already
// decided or already expired approval never emits twice.
func (s *Service) publishApprovalResolved(ctx context.Context, tx *store.DomainTx, ap store.Approval, status, actorType, decidedBy string) error {
	if s.events == nil {
		return nil
	}
	data := events.ApprovalResolvedData{
		EntityType: "approval", EntityID: ap.ID, ApprovalID: ap.ID, Status: status,
		PrincipalID: ap.PrincipalID, Kind: ap.Kind, NodeID: ap.NodeID, Operation: ap.Operation,
		DecidedBy: decidedBy, ActorType: actorType,
	}
	_, err := s.events.PublishTx(ctx, tx, events.PublishInput{
		Type:       events.TypeApprovalResolved,
		Visibility: events.PrincipalVisibility(ap.PrincipalID),
		Data:       data,
	})
	return err
}
