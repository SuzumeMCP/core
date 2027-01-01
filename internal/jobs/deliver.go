package jobs

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/SuzumeMCP/server/internal/authz"
	"github.com/SuzumeMCP/server/internal/errors"
	"github.com/SuzumeMCP/server/internal/store"
)

const sqlSelectJobsByApproval = `SELECT id FROM jobs WHERE approval_id = ? AND state = 'queued' ORDER BY created_at`

var npCodeRe = regexp.MustCompile(`^[A-Z]{3}[0-9]{3}$`)

// normalizeNPCode turns a Node-reported 3-letter error code (for example
// "OPS709" from an ack rejection) into its catalog form ("NP_OPS709"). The
// value is only accepted when it matches the 3-letter + 3-digit pattern.
func normalizeNPCode(code, fallback string) string {
	c := strings.TrimSpace(code)
	c = strings.TrimPrefix(c, "NP_")
	if !npCodeRe.MatchString(c) {
		return fallback
	}
	return "NP_" + c
}

// Deliver implements GET /node/v0/jobs: it returns the deliverable jobs of
// nodeID and the cancellation notices for recently cancelled jobs.
//
// Every candidate is re-evaluated immediately before delivery, inside the
// same transaction that marks it delivered: the approval state and its
// request_hash binding, the stop / sign / guardrail / grant / principal state
// through authz.Engine.RecheckForDelivery, and the declared operation hash.
// A job that no longer passes is cancelled (reason recorded) and never
// delivered. A job whose exclusive lock key is held by another active job
// stays queued (SNP §7: JOB503 is never a bare HTTP error on delivery).
func (s *Service) Deliver(ctx context.Context, nodeID string) (*DeliveryBatch, *errors.Error) {
	batch := &DeliveryBatch{Jobs: []DeliveryJob{}, Cancel: []string{}}
	now := s.nowUnix()
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		if _, err := txExpireLeases(ctx, tx, now); err != nil {
			return err
		}
		if _, err := txRequeueExpiredAcks(ctx, tx, now); err != nil {
			return err
		}
		cancel, err := txCancelledIDsForNode(ctx, tx, nodeID, now-300)
		if err != nil {
			return err
		}
		if len(cancel) > 0 {
			batch.Cancel = cancel
		}
		queued, err := txQueuedJobsForNode(ctx, tx, nodeID)
		if err != nil {
			return err
		}
		for _, j := range queued {
			ok, derr := s.tryDeliverJob(ctx, tx, j, now, batch)
			if derr != nil {
				return derr
			}
			_ = ok
		}
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, jobErr("NP_SYS803", "job delivery failed")
	}
	return batch, nil
}

// tryDeliverJob re-evaluates one queued job and, when it still passes,
// acquires its exclusive lock and marks it delivered.
func (s *Service) tryDeliverJob(ctx context.Context, tx *store.DomainTx, j Job, now int64, batch *DeliveryBatch) (bool, error) {
	approvalState := ""
	if j.ApprovalID != "" {
		a, ok := s.approvalByID(ctx, j.ApprovalID)
		if !ok {
			return false, txCancelJob(ctx, tx, j.ID, "SV_APR301", now)
		}
		switch a.Status {
		case store.ApprovalPending:
			if a.ExpiresAt <= now {
				if _, err := tx.Exec(ctx, sqlApprovalExpire, a.ID, now); err != nil {
					return false, err
				}
				return false, txCancelJob(ctx, tx, j.ID, "SV_APR302", now)
			}
			return false, nil // awaiting approval: stays queued
		case store.ApprovalDenied:
			return false, txCancelJob(ctx, tx, j.ID, "SV_APR201", now)
		case store.ApprovalExpired:
			return false, txCancelJob(ctx, tx, j.ID, "SV_APR302", now)
		case store.ApprovalApproved, store.ApprovalConsumed:
			// The approval binds command, cwd, env, node_id, args and
			// operation_hash through request_hash; any drift after approval is
			// rejected and the job is cancelled.
			rh, herr := requestHashFor(j.NodeID, j.OperationHash, []byte(j.ArgsJSON))
			if herr != nil || rh != a.RequestHash {
				return false, txCancelJob(ctx, tx, j.ID, "SV_APR201", now)
			}
			approvalState = authz.ApprovalApproved
		default:
			return false, txCancelJob(ctx, tx, j.ID, "SV_APR201", now)
		}
	}

	principal, perr := s.st.GetPrincipal(ctx, j.PrincipalID)
	if perr != nil {
		if store.IsKind(perr, store.KindNotFound) {
			return false, txCancelJob(ctx, tx, j.ID, "SV_AUT203", now)
		}
		return false, perr
	}
	node, nerr := s.st.NodeGet(ctx, j.NodeID)
	if nerr != nil {
		if store.IsKind(nerr, store.KindNotFound) {
			return false, txCancelJob(ctx, tx, j.ID, "NP_AUT205", now)
		}
		return false, nerr
	}
	areq := authz.Request{
		Surface:                authz.SurfaceNode,
		PrincipalID:            j.PrincipalID,
		PrincipalStatus:        principal.Status,
		NodeID:                 j.NodeID,
		Operation:              j.Operation,
		OperationHash:          j.OperationHash,
		CheckOperationApproval: true,
		Command:                argString([]byte(j.ArgsJSON), "command"),
		CWD:                    argString([]byte(j.ArgsJSON), "cwd"),
		Env:                    argEnv([]byte(j.ArgsJSON)),
		Resource:               resourceForOperation(j.Operation),
		Approval:               approvalState,
	}
	if cwd := areq.CWD; cwd != "" {
		areq.Path = cwd
		areq.PathMode = authz.PathModeNative
		if strings.HasPrefix(strings.ToLower(node.Platform), "windows") {
			areq.PathStyle = "windows"
		} else {
			areq.PathStyle = "posix"
		}
	}
	decision := s.authz.RecheckForDelivery(ctx, areq)
	if !decision.Allowed {
		if decision.ApprovalRequired {
			return false, nil
		}
		code := decision.Code
		if code == "" {
			code = "NP_AUT205"
		}
		return false, txCancelJob(ctx, tx, j.ID, code, now)
	}

	if j.ExclusiveKey != "" {
		free, lerr := s.lockAvailable(ctx, tx, j, now)
		if lerr != nil {
			return false, lerr
		}
		if !free {
			return false, nil // stays queued until the lock is released
		}
		if _, err := tx.Exec(ctx, sqlLockReplace, j.ExclusiveKey, j.ID, now, now+LockIdleLeaseSec); err != nil {
			return false, err
		}
	}
	n, err := tx.Exec(ctx, sqlMarkDelivered, now, now+int64(j.AckWithinSec), now+LockIdleLeaseSec, j.ID)
	if err != nil {
		return false, err
	}
	if n != 1 {
		return false, nil
	}
	dj := DeliveryJob{
		ID: j.ID, Operation: j.Operation, OperationHash: j.OperationHash, Args: json.RawMessage(j.ArgsJSON),
		TimeoutSec: j.TimeoutSec, AckWithinSec: j.AckWithinSec,
		Actor: DeliveryActor{Label: actorLabel(principal), Kind: principal.Kind, Overlay: principal.Kind == "ai"},
	}
	if j.TargetID != "" {
		t := j.TargetID
		dj.TargetID = &t
	}
	if j.Live {
		fps := DefaultLiveFPS
		if j.FPS != nil {
			fps = *j.FPS
		}
		dj.Live = true
		dj.LiveOptions = &LiveOptions{FPS: fps, MaxFrames: j.MaxFrames}
	}
	batch.Jobs = append(batch.Jobs, dj)
	return true, nil
}

func actorLabel(p store.Principal) string {
	if strings.TrimSpace(p.Name) != "" {
		return p.Name
	}
	if strings.TrimSpace(p.DisplayName) != "" {
		return p.DisplayName
	}
	return p.ID
}

// lockAvailable reports whether the exclusive lock of j is free (no row, the
// same job holds it, or the holder is no longer an active job).
func (s *Service) lockAvailable(ctx context.Context, tx *store.DomainTx, j Job, now int64) (bool, error) {
	var holder string
	found, err := tx.QueryRow(ctx, sqlLockGet, []any{j.ExclusiveKey}, &holder)
	if err != nil {
		return false, err
	}
	if !found {
		return true, nil
	}
	if holder == j.ID {
		return true, nil
	}
	hj, ok, herr := txGetJob(ctx, tx, holder)
	if herr != nil {
		return false, herr
	}
	if !ok {
		// Orphaned lock row: release it.
		if _, err := tx.Exec(ctx, sqlLockReleaseKey, j.ExclusiveKey, holder); err != nil {
			return false, err
		}
		return true, nil
	}
	active := hj.State == StateDelivered || hj.State == StateAcked || hj.State == StateRunning
	if !active || (hj.LeaseExpiresAt > 0 && hj.LeaseExpiresAt <= now) {
		if _, err := tx.Exec(ctx, sqlLockReleaseKey, j.ExclusiveKey, holder); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// DeliverLongPoll polls Deliver until a job or cancellation is available or
// wait elapses (SNP §2 long-poll).
func (s *Service) DeliverLongPoll(ctx context.Context, nodeID string, wait time.Duration) (*DeliveryBatch, *errors.Error) {
	deadline := time.Now().Add(wait)
	for {
		b, e := s.Deliver(ctx, nodeID)
		if e != nil {
			return nil, e
		}
		if !b.Empty() || wait <= 0 || !time.Now().Before(deadline) {
			return b, nil
		}
		select {
		case <-ctx.Done():
			return b, nil
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Ack implements POST /node/v0/jobs/{id}/ack. On success it returns the
// updated job (204). Cancel wins over ack (409 NP_JOB505); an ack arriving
// after ack_within_sec is 409 NP_JOB506 and the job becomes eligible for
// redispatch; an accepted ack whose exclusive lock is held by another active
// job is 409 NP_JOB503 and the job stays queued.
//
// State changes made together with a 409 (requeue on expiry, requeue on lock
// contention) are committed before the error is returned.
func (s *Service) Ack(ctx context.Context, nodeID, jobID string, in AckInput) (*JobView, *errors.Error) {
	if !validJobID(jobID) {
		return nil, jobErr("NP_TRN106", "job not found")
	}
	now := s.nowUnix()
	var (
		out    *JobView
		denial *errors.Error
	)
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found || j.NodeID != nodeID {
			denial = jobErr("NP_TRN106", "job not found")
			return nil
		}
		switch j.State {
		case StateCancelled:
			denial = jobErr("NP_JOB505", "job was cancelled before the ack was processed")
			return nil
		case StateDelivered:
			if j.AckDeadlineAt > 0 && j.AckDeadlineAt <= now {
				if err := txReleaseLock(ctx, tx, j.ID); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, sqlRequeueExpiredAck, j.ID); err != nil {
					return err
				}
				denial = jobErr("NP_JOB506", "the ack_within_sec deadline passed before the ack arrived")
				return nil
			}
			if !in.Accepted {
				code := normalizeNPCode(in.ErrorCode, "NP_OPS709")
				if _, err := tx.Exec(ctx, sqlMarkRejectedFail, code, now, j.ID); err != nil {
					return err
				}
				if err := txReleaseLock(ctx, tx, j.ID); err != nil {
					return err
				}
				v := j.View()
				v.State, v.ResultState, v.ErrorCode, v.FinishedAt = StateFailed, ResultFailed, code, now
				out = &v
				return nil
			}
			if j.ExclusiveKey != "" {
				free, lerr := s.lockAvailable(ctx, tx, j, now)
				if lerr != nil {
					return lerr
				}
				if !free {
					// Contended exclusive lock: refuse the ack and return the
					// job to the queue (retryable JOB503).
					if err := txReleaseLock(ctx, tx, j.ID); err != nil {
						return err
					}
					if _, err := tx.Exec(ctx, sqlRequeueExpiredAck, j.ID); err != nil {
						return err
					}
					denial = jobErr("NP_JOB503", "exclusive lock is held by another active job")
					return nil
				}
				if _, err := tx.Exec(ctx, sqlLockReplace, j.ExclusiveKey, j.ID, now, now+LockIdleLeaseSec); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(ctx, sqlMarkAcked, now, now, now+LockIdleLeaseSec, j.ID); err != nil {
				return err
			}
			v := j.View()
			v.State, v.AckedAt, v.StartedAt, v.LeaseExpiresAt = StateAcked, now, now, now+LockIdleLeaseSec
			out = &v
			return nil
		case StateAcked, StateRunning:
			// Idempotent replay of an accepted ack.
			v := j.View()
			out = &v
			return nil
		default:
			denial = jobErr("NP_JOB506", "job is no longer awaiting an ack")
			return nil
		}
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, jobErr("NP_SYS803", "ack failed")
	}
	if denial != nil {
		return nil, denial
	}
	return out, nil
}

// Cancel cancels a job from the Console (POST /console/v0/jobs/{id}/cancel).
// The job becomes cancelled with NP_JOB505, its exclusive lock is released and
// a live session ends; cancelling an already cancelled job is idempotent.
func (s *Service) Cancel(ctx context.Context, jobID string) (*JobView, *errors.Error) {
	if !validJobID(jobID) {
		return nil, errors.New("CO_RES301").WithDetail("job does not exist")
	}
	now := s.nowUnix()
	var out *JobView
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found {
			return errors.New("CO_RES301").WithDetail("job does not exist")
		}
		switch j.State {
		case StateCancelled:
			v := j.View()
			out = &v
			return nil
		case StateSucceeded, StateFailed, StateUnknown, StateExpired:
			return errors.New("SV_REQ402").WithDetail("job is already terminal")
		}
		if err := txCancelJob(ctx, tx, j.ID, "NP_JOB505", now); err != nil {
			return err
		}
		// A pending approval of the cancelled job is denied so it cannot be
		// used to re-run anything.
		if j.ApprovalID != "" {
			if _, err := tx.Exec(ctx, `UPDATE approvals SET status = 'denied', decided_at = ?, decision_reason = 'job cancelled'
				WHERE id = ? AND status = 'pending'`, now, j.ApprovalID); err != nil {
				return err
			}
		}
		v := j.View()
		v.State, v.ResultState, v.ErrorCode, v.FinishedAt = StateCancelled, ResultCancelled, "NP_JOB505", now
		out = &v
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, errors.New("SV_SYS902").WithDetail("job cancel failed")
	}
	return out, nil
}

// ApprovalDecided syncs queued jobs with a Console approval decision: a
// denied (or expired) approval cancels the bound job immediately; an approval
// leaves the job queued and the next Deliver re-evaluates it.
func (s *Service) ApprovalDecided(ctx context.Context, approvalID string, approve bool) {
	if approve || approvalID == "" {
		return
	}
	now := s.nowUnix()
	_ = s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		ids, err := txIDsForQuery(ctx, tx, sqlSelectJobsByApproval, []any{approvalID})
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := txCancelJob(ctx, tx, id, "SV_APR201", now); err != nil {
				return err
			}
		}
		return nil
	})
}

// Job returns one job by id (Console GET /console/v0/jobs/{id}).
func (s *Service) Job(ctx context.Context, jobID string) (*JobView, *errors.Error) {
	if !validJobID(jobID) {
		return nil, errors.New("CO_RES301").WithDetail("job does not exist")
	}
	var v *JobView
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		j, found, gerr := txGetJob(ctx, tx, jobID)
		if gerr != nil {
			return gerr
		}
		if !found {
			return errors.New("CO_RES301").WithDetail("job does not exist")
		}
		jv := j.View()
		v = &jv
		return nil
	})
	if err != nil {
		if e, ok := errors.As(err); ok {
			return nil, e
		}
		return nil, errors.New("SV_SYS902").WithDetail("job lookup failed")
	}
	return v, nil
}

// List returns jobs newest first with optional filters (Console
// GET /console/v0/jobs).
func (s *Service) List(ctx context.Context, f JobFilter) ([]JobView, *errors.Error) {
	var out []JobView
	err := s.st.WithDomainTx(ctx, func(tx *store.DomainTx) error {
		rows, lerr := txListJobs(ctx, tx, f.State, f.NodeID, f.PrincipalID, f.Limit)
		if lerr != nil {
			return lerr
		}
		out = make([]JobView, 0, len(rows))
		for _, j := range rows {
			out = append(out, j.View())
		}
		return nil
	})
	if err != nil {
		return nil, errors.New("SV_SYS902").WithDetail("job listing failed")
	}
	return out, nil
}
