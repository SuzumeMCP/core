package store

import (
	"context"
	"database/sql"
)

// Approvals, guides and guide proposals (PR-11, plan §2.3.5).

// ---------------------------------------------------------------- approvals

// Approval is one approvals row. DecidedAt / ConsumedAt 0 mean "not yet".
type Approval struct {
	ID             string
	PrincipalID    string
	Kind           string
	NodeID         string
	Operation      string
	RequestJSON    string
	RequestHash    string
	Status         string
	CreatedAt      int64
	ExpiresAt      int64
	DecidedAt      int64
	DecidedBy      string
	DecisionReason string
	ConsumedAt     int64
}

// Approval status values (approvals.status CHECK).
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
	ApprovalExpired  = "expired"
	ApprovalConsumed = "consumed"
)

const approvalColumns = `id, principal_id, kind, COALESCE(node_id,''), COALESCE(operation,''), request_json, request_hash,
	status, created_at, expires_at, COALESCE(decided_at,0), COALESCE(decided_by,''), COALESCE(decision_reason,''), COALESCE(consumed_at,0)`

func scanApproval(sc interface{ Scan(...any) error }) (Approval, error) {
	var a Approval
	err := sc.Scan(&a.ID, &a.PrincipalID, &a.Kind, &a.NodeID, &a.Operation, &a.RequestJSON, &a.RequestHash,
		&a.Status, &a.CreatedAt, &a.ExpiresAt, &a.DecidedAt, &a.DecidedBy, &a.DecisionReason, &a.ConsumedAt)
	return a, err
}

// ApprovalCreate inserts a pending approval request.
func (s *Store) ApprovalCreate(ctx context.Context, a Approval) error {
	if a.Status == "" {
		a.Status = ApprovalPending
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO approvals (id, principal_id, kind, node_id, operation, request_json, request_hash, status,
			   created_at, expires_at, decided_at, decided_by, decision_reason, consumed_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)`,
			a.ID, a.PrincipalID, a.Kind, nullIfEmpty(a.NodeID), nullIfEmpty(a.Operation), a.RequestJSON, a.RequestHash,
			a.Status, a.CreatedAt, a.ExpiresAt); err != nil {
			return convertError("insert approvals", err)
		}
		return nil
	})
}

// ApprovalGet returns one approval or KindNotFound.
func (s *Store) ApprovalGet(ctx context.Context, id string) (Approval, error) {
	a, err := scanApproval(s.read.QueryRowContext(ctx, `SELECT `+approvalColumns+` FROM approvals WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return Approval{}, storeErr(KindNotFound, "approval not found")
	}
	if err != nil {
		return Approval{}, convertError("select approvals", err)
	}
	return a, nil
}

// ApprovalExpireDue moves pending approvals whose expires_at has passed to
// expired and returns how many rows changed.
func (s *Store) ApprovalExpireDue(ctx context.Context, now int64) (int64, error) {
	var n int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE approvals SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?`, now)
		if eerr != nil {
			return convertError("expire approvals", eerr)
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return n, err
}

// ApprovalList returns approvals newest first. status "" lists every status.
// limit <= 0 means the default list limit (100), capped at 500.
func (s *Store) ApprovalList(ctx context.Context, status string, limit int) ([]Approval, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	q := `SELECT ` + approvalColumns + ` FROM approvals`
	args := []any{}
	if status != "" {
		q += ` WHERE status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, convertError("select approvals", err)
	}
	defer rows.Close()
	var out []Approval
	for rows.Next() {
		a, serr := scanApproval(rows)
		if serr != nil {
			return nil, convertError("scan approvals", serr)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate approvals", err)
	}
	return out, nil
}

// ApprovalDecide moves a pending approval to approved or denied. When the
// approval is no longer pending (or has expired) it returns the stored row
// with decided=false.
func (s *Store) ApprovalDecide(ctx context.Context, id, status, decidedBy, reason string, now int64) (Approval, bool, error) {
	var out Approval
	var decided bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		a, qerr := scanApproval(tx.q.QueryRowContext(ctx, `SELECT `+approvalColumns+` FROM approvals WHERE id = ?`, id))
		if qerr == sql.ErrNoRows {
			return storeErr(KindNotFound, "approval not found")
		}
		if qerr != nil {
			return convertError("select approval", qerr)
		}
		out = a
		if a.Status != ApprovalPending {
			return nil
		}
		if a.ExpiresAt <= now {
			if _, uerr := tx.q.ExecContext(ctx, `UPDATE approvals SET status = 'expired' WHERE id = ? AND status = 'pending'`, id); uerr != nil {
				return convertError("expire approval", uerr)
			}
			out.Status = ApprovalExpired
			return nil
		}
		if _, uerr := tx.q.ExecContext(ctx,
			`UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?, decision_reason = ?
			  WHERE id = ? AND status = 'pending'`,
			status, now, nullIfEmpty(decidedBy), nullIfEmpty(reason), id); uerr != nil {
			return convertError("decide approval", uerr)
		}
		out.Status, out.DecidedAt, out.DecidedBy, out.DecisionReason = status, now, decidedBy, reason
		decided = true
		return nil
	})
	return out, decided, err
}

// Approval statements executed inside a domain transaction (PR-E3). The
// domain decides and expires approvals in the same DomainTx that appends the
// approval.resolved event, so the status change and the event commit or roll
// back together.
const (
	sqlApprovalSelect = `SELECT ` + approvalColumns + ` FROM approvals WHERE id = ?`

	sqlApprovalMarkDecided = `UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?, decision_reason = ?
		WHERE id = ? AND status = 'pending' AND expires_at > ?`

	sqlApprovalDueIDs = `SELECT id FROM approvals
		WHERE status = 'pending' AND expires_at <= ? ORDER BY created_at, id`
)

// ApprovalGetTx returns one approval inside the write transaction. found is
// false when no row has the id.
func (t *DomainTx) ApprovalGetTx(ctx context.Context, id string) (Approval, bool, error) {
	var a Approval
	found, err := t.queryRow(ctx, sqlApprovalSelect, []any{id},
		&a.ID, &a.PrincipalID, &a.Kind, &a.NodeID, &a.Operation, &a.RequestJSON, &a.RequestHash,
		&a.Status, &a.CreatedAt, &a.ExpiresAt, &a.DecidedAt, &a.DecidedBy, &a.DecisionReason, &a.ConsumedAt)
	if err != nil || !found {
		return Approval{}, false, err
	}
	return a, true, nil
}

// ApprovalMarkDecided moves a pending, unexpired approval to approved or
// denied. It returns the number of rows changed (0 when the approval is no
// longer pending or has already expired).
func (t *DomainTx) ApprovalMarkDecided(ctx context.Context, id, status, decidedBy, reason string, now int64) (int64, error) {
	return t.exec(ctx, sqlApprovalMarkDecided, status, now, nullIfEmpty(decidedBy), nullIfEmpty(reason), id, now)
}

// ApprovalMarkExpired moves a pending approval whose expires_at has passed to
// expired. It returns the number of rows changed (0 when the approval is no
// longer pending or is not due yet).
func (t *DomainTx) ApprovalMarkExpired(ctx context.Context, id string, now int64) (int64, error) {
	return t.exec(ctx, sqlApprovalExpire, id, now)
}

// ApprovalDueIDs lists the ids of pending approvals whose expires_at has
// passed, oldest first.
func (t *DomainTx) ApprovalDueIDs(ctx context.Context, now int64) ([]string, error) {
	return t.queryStrings(ctx, sqlApprovalDueIDs, []any{now})
}

// ---------------------------------------------------------------- guides

// Guide is one guides row. SourceNodeID / SourceDocID are set when the guide
// was promoted from an approved node_docs entry.
type Guide struct {
	ID           string
	Title        string
	Body         string
	Status       string
	SourceNodeID string
	SourceDocID  string
	CreatedAt    int64
	UpdatedAt    int64
}

// Guide status values.
const (
	GuideStatusApproved = "approved"
	GuideStatusPending  = "pending"
)

const guideColumns = `id, title, body, status, COALESCE(source_node_id,''), COALESCE(source_doc_id,''), created_at, updated_at`

func scanGuide(sc interface{ Scan(...any) error }) (Guide, error) {
	var g Guide
	err := sc.Scan(&g.ID, &g.Title, &g.Body, &g.Status, &g.SourceNodeID, &g.SourceDocID, &g.CreatedAt, &g.UpdatedAt)
	return g, err
}

// GuideCreate inserts a guide.
func (s *Store) GuideCreate(ctx context.Context, g Guide) error {
	if g.Status == "" {
		g.Status = GuideStatusApproved
	}
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO guides (id, title, body, status, source_node_id, source_doc_id, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			g.ID, g.Title, g.Body, g.Status, nullIfEmpty(g.SourceNodeID), nullIfEmpty(g.SourceDocID), g.CreatedAt, g.UpdatedAt); err != nil {
			return convertError("insert guides", err)
		}
		return nil
	})
}

// GuideGet returns one guide or KindNotFound.
func (s *Store) GuideGet(ctx context.Context, id string) (Guide, error) {
	g, err := scanGuide(s.read.QueryRowContext(ctx, `SELECT `+guideColumns+` FROM guides WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return Guide{}, storeErr(KindNotFound, "guide not found")
	}
	if err != nil {
		return Guide{}, convertError("select guides", err)
	}
	return g, nil
}

// GuideList returns the guides with the given status ("" = every status),
// newest first.
func (s *Store) GuideList(ctx context.Context, status string) ([]Guide, error) {
	q := `SELECT ` + guideColumns + ` FROM guides`
	args := []any{}
	if status != "" {
		q += ` WHERE status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY updated_at DESC, id DESC`
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, convertError("select guides", err)
	}
	defer rows.Close()
	var out []Guide
	for rows.Next() {
		g, serr := scanGuide(rows)
		if serr != nil {
			return nil, convertError("scan guides", serr)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate guides", err)
	}
	return out, nil
}

// GuideUpdate replaces title/body/status of an existing guide and bumps
// updated_at.
func (s *Store) GuideUpdate(ctx context.Context, g Guide) (bool, error) {
	var found bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx,
			`UPDATE guides SET title = ?, body = ?, status = ?, updated_at = ? WHERE id = ?`,
			g.Title, g.Body, g.Status, g.UpdatedAt, g.ID)
		if eerr != nil {
			return convertError("update guides", eerr)
		}
		n, _ := res.RowsAffected()
		found = n == 1
		return nil
	})
	return found, err
}

// GuideDelete removes a guide.
func (s *Store) GuideDelete(ctx context.Context, id string) (bool, error) {
	var found bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		res, eerr := tx.q.ExecContext(ctx, `DELETE FROM guides WHERE id = ?`, id)
		if eerr != nil {
			return convertError("delete guides", eerr)
		}
		n, _ := res.RowsAffected()
		found = n == 1
		return nil
	})
	return found, err
}

// GuidePromoteFromNodeDoc creates or updates the guide sourced from the
// approved node document (source_node_id, source_doc_id). Re-approving a new
// hash of the same document updates the existing guide in place so a node
// cannot multiply guides by re-sending content.
func (s *Store) GuidePromoteFromNodeDoc(ctx context.Context, nodeID, docID, newID, title, body string, now int64) (Guide, error) {
	var out Guide
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		row := tx.q.QueryRowContext(ctx,
			`SELECT `+guideColumns+` FROM guides WHERE source_node_id = ? AND source_doc_id = ? ORDER BY created_at LIMIT 1`,
			nodeID, docID)
		g, qerr := scanGuide(row)
		switch {
		case qerr == nil:
			if _, uerr := tx.q.ExecContext(ctx,
				`UPDATE guides SET title = ?, body = ?, status = 'approved', updated_at = ? WHERE id = ?`,
				title, body, now, g.ID); uerr != nil {
				return convertError("update promoted guide", uerr)
			}
			g.Title, g.Body, g.Status, g.UpdatedAt = title, body, GuideStatusApproved, now
			out = g
			return nil
		case qerr != sql.ErrNoRows:
			return convertError("select promoted guide", qerr)
		}
		g = Guide{ID: newID, Title: title, Body: body, Status: GuideStatusApproved, SourceNodeID: nodeID, SourceDocID: docID, CreatedAt: now, UpdatedAt: now}
		if _, ierr := tx.q.ExecContext(ctx,
			`INSERT INTO guides (id, title, body, status, source_node_id, source_doc_id, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			g.ID, g.Title, g.Body, g.Status, g.SourceNodeID, g.SourceDocID, g.CreatedAt, g.UpdatedAt); ierr != nil {
			return convertError("insert promoted guide", ierr)
		}
		out = g
		return nil
	})
	return out, err
}

// GuideDeleteBySource removes the guide sourced from (nodeID, docID), used
// when a promoted document is rejected again.
func (s *Store) GuideDeleteBySource(ctx context.Context, nodeID, docID string) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM guides WHERE source_node_id = ? AND source_doc_id = ?`, nodeID, docID); err != nil {
			return convertError("delete promoted guide", err)
		}
		return nil
	})
}

// ---------------------------------------------------------------- guide proposals

// GuideProposal is one guide_proposals row.
type GuideProposal struct {
	ID          string
	GuideID     string
	ProposedBy  string
	PayloadJSON string
	Status      string
	CreatedAt   int64
	DecidedAt   int64
	DecidedBy   string
}

// Guide proposal statuses.
const (
	ProposalPending  = "pending"
	ProposalAccepted = "accepted"
	ProposalRejected = "rejected"
)

const proposalColumns = `id, COALESCE(guide_id,''), proposed_by, payload_json, status, created_at, COALESCE(decided_at,0), COALESCE(decided_by,'')`

func scanProposal(sc interface{ Scan(...any) error }) (GuideProposal, error) {
	var p GuideProposal
	err := sc.Scan(&p.ID, &p.GuideID, &p.ProposedBy, &p.PayloadJSON, &p.Status, &p.CreatedAt, &p.DecidedAt, &p.DecidedBy)
	return p, err
}

// GuideProposalCreate inserts a proposal.
func (s *Store) GuideProposalCreate(ctx context.Context, p GuideProposal) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO guide_proposals (id, guide_id, proposed_by, payload_json, status, created_at, decided_at, decided_by)
			 VALUES (?, ?, ?, ?, 'pending', ?, NULL, NULL)`,
			p.ID, nullIfEmpty(p.GuideID), p.ProposedBy, p.PayloadJSON, p.CreatedAt); err != nil {
			return convertError("insert guide_proposals", err)
		}
		return nil
	})
}

// GuideProposalGet returns one proposal or KindNotFound.
func (s *Store) GuideProposalGet(ctx context.Context, id string) (GuideProposal, error) {
	p, err := scanProposal(s.read.QueryRowContext(ctx, `SELECT `+proposalColumns+` FROM guide_proposals WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return GuideProposal{}, storeErr(KindNotFound, "guide proposal not found")
	}
	if err != nil {
		return GuideProposal{}, convertError("select guide_proposals", err)
	}
	return p, nil
}

// GuideProposalList returns proposals newest first; status "" lists all.
func (s *Store) GuideProposalList(ctx context.Context, status string) ([]GuideProposal, error) {
	q := `SELECT ` + proposalColumns + ` FROM guide_proposals`
	args := []any{}
	if status != "" {
		q += ` WHERE status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY created_at DESC, id DESC`
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, convertError("select guide_proposals", err)
	}
	defer rows.Close()
	var out []GuideProposal
	for rows.Next() {
		p, serr := scanProposal(rows)
		if serr != nil {
			return nil, convertError("scan guide_proposals", serr)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate guide_proposals", err)
	}
	return out, nil
}

// GuideProposalDecide marks a pending proposal accepted or rejected; already
// decided proposals return decided=false with the stored row.
func (s *Store) GuideProposalDecide(ctx context.Context, id, status, decidedBy string, now int64) (GuideProposal, bool, error) {
	var out GuideProposal
	var decided bool
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		p, qerr := scanProposal(tx.q.QueryRowContext(ctx, `SELECT `+proposalColumns+` FROM guide_proposals WHERE id = ?`, id))
		if qerr == sql.ErrNoRows {
			return storeErr(KindNotFound, "guide proposal not found")
		}
		if qerr != nil {
			return convertError("select guide_proposal", qerr)
		}
		out = p
		if p.Status != ProposalPending {
			return nil
		}
		if _, uerr := tx.q.ExecContext(ctx,
			`UPDATE guide_proposals SET status = ?, decided_at = ?, decided_by = ? WHERE id = ? AND status = 'pending'`,
			status, now, nullIfEmpty(decidedBy), id); uerr != nil {
			return convertError("decide guide_proposal", uerr)
		}
		out.Status, out.DecidedAt, out.DecidedBy = status, now, decidedBy
		decided = true
		return nil
	})
	return out, decided, err
}
