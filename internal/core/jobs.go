package core

import (
	"context"

	"github.com/SuzumeMCP/server/internal/audit"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/jobs"
)

// PR-12 job use cases. Every entry point (MCP tools of PR-16, the Console,
// AI principals) reaches the job queue through these wrappers, which call
// the single jobs.Service.Enqueue window.

func (a *App) requireJobs() *errors.Error {
	if a.jobs == nil {
		return notWired("jobs service")
	}
	return nil
}

// EnqueueJob submits a job through the single Enqueue window. The principal
// defaults to the authenticated actor when the input leaves it empty.
func (a *App) EnqueueJob(ctx context.Context, actor Actor, in jobs.EnqueueInput) (*jobs.EnqueueResult, *errors.Error) {
	if e := a.requireJobs(); e != nil {
		return nil, e
	}
	if in.PrincipalID == "" {
		in.PrincipalID = actor.PrincipalID
	}
	res, e := a.jobs.Enqueue(ctx, in)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionJobEnqueued, "job", res.Job.ID, audit.OutcomeSuccess, map[string]any{
		"node_id": res.Job.NodeID, "operation": res.Job.Operation, "status": res.Status,
	})
	return res, nil
}

// ListJobs returns jobs newest first (Console GET /console/v0/jobs). The
// arguments are primitives so the Console entry never imports internal/jobs.
func (a *App) ListJobs(ctx context.Context, state, nodeID, principalID string, limit int) ([]jobs.JobView, *errors.Error) {
	if e := a.requireJobs(); e != nil {
		return nil, e
	}
	views, e := a.jobs.List(ctx, jobs.JobFilter{State: state, NodeID: nodeID, PrincipalID: principalID, Limit: limit})
	if e != nil {
		return nil, e
	}
	for i := range views {
		a.extendJobView(ctx, &views[i])
	}
	return views, nil
}

// GetJob returns one job (Console GET /console/v0/jobs/{id}).
func (a *App) GetJob(ctx context.Context, id string) (*jobs.JobView, *errors.Error) {
	if e := a.requireJobs(); e != nil {
		return nil, e
	}
	v, e := a.jobs.Job(ctx, id)
	if e != nil {
		return nil, e
	}
	a.extendJobView(ctx, v)
	return v, nil
}

// CancelJob cancels a job (Console POST /console/v0/jobs/{id}/cancel).
func (a *App) CancelJob(ctx context.Context, actor Actor, id, reason string) (*jobs.JobView, *errors.Error) {
	if e := a.requireJobs(); e != nil {
		return nil, e
	}
	if len(reason) > 500 {
		return nil, invalidParam("reason is too long")
	}
	// The caller's audit actor type (owner / cli / ai) is recorded as the
	// job.finished actor_type of the cancellation event (PR-E3).
	v, e := a.jobs.CancelBy(ctx, id, actor.Type)
	if e != nil {
		return nil, e
	}
	a.recordAudit(ctx, actor, audit.ActionJobCancelled, "job", v.ID, audit.OutcomeSuccess, map[string]any{
		"node_id": v.NodeID, "operation": v.Operation, "reason": reason,
	})
	return v, nil
}
