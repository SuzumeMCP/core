package core

import (
	"context"

	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/events"
	"github.com/SuzumeMCP/server/internal/store"
)

// PR-E3: approval.resolved publication. Every approval that leaves pending
// (approved, denied or expired) appends exactly one approval.resolved event
// with events.Service.PublishTx inside the same store.DomainTx that changes
// the approvals row, so the status change and the event commit or roll back
// together.

// publishApprovalResolved appends one approval.resolved event inside tx.
// Callers invoke it only after a guarded UPDATE changed the row (pending ->
// approved / denied / expired), so an already decided or already expired
// approval never emits a second event.
//
// The payload carries identifiers, the final status and the actor only: the
// request body, argument values and the operator's free-text reason stay out
// of the event stream.
func (a *App) publishApprovalResolved(ctx context.Context, tx *store.DomainTx, ap store.Approval, status, actorType, decidedBy string) error {
	if a.events == nil {
		return nil
	}
	data := events.ApprovalResolvedData{
		EntityType: "approval", EntityID: ap.ID, ApprovalID: ap.ID, Status: status,
		PrincipalID: ap.PrincipalID, Kind: ap.Kind, NodeID: ap.NodeID, Operation: ap.Operation,
		DecidedBy: decidedBy, ActorType: actorType,
	}
	_, err := a.events.PublishTx(ctx, tx, events.PublishInput{
		Type:       events.TypeApprovalResolved,
		Visibility: events.PrincipalVisibility(ap.PrincipalID),
		Data:       data,
	})
	return err
}

// expireDueApprovals moves every pending approval whose expires_at <= now to
// expired and publishes one approval.resolved event (status expired,
// actor_type system) per approval in the same transaction. The guarded UPDATE
// only touches rows that are still pending, so a repeated call emits nothing.
// It returns the number of approvals that expired in this pass.
func (a *App) expireDueApprovals(ctx context.Context, now int64) (int64, *errors.Error) {
	if a.st == nil {
		return 0, nil
	}
	var changed int64
	err := a.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		ids, derr := tx.ApprovalDueIDs(ctx, now)
		if derr != nil {
			return derr
		}
		for _, id := range ids {
			cur, found, gerr := tx.ApprovalGetTx(ctx, id)
			if gerr != nil {
				return gerr
			}
			if !found {
				continue
			}
			n, uerr := tx.ApprovalMarkExpired(ctx, id, now)
			if uerr != nil {
				return uerr
			}
			if n == 0 {
				continue
			}
			if perr := a.publishApprovalResolved(ctx, tx, cur, store.ApprovalExpired, "system", ""); perr != nil {
				return perr
			}
			changed++
		}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return 0, e
		}
		return 0, errors.New("SV_SYS902").WithDetail("approval expiry failed")
	}
	return changed, nil
}
