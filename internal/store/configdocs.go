package store

import (
	"context"
	"database/sql"
)

// Configuration documents (config_docs: guardrails, settings, features,
// mcp_aliases), the guardrails rule table and emergency stops (stops).
// All SQL for these tables lives here (PR-11, plan §2.3.5).

// ---------------------------------------------------------------- config_docs

// ConfigDoc is one config_docs row. A document that has never been written is
// reported with Version 0 and ETag "\"0\"" so the first PUT can use it as the
// If-Match precondition.
type ConfigDoc struct {
	Name      string
	Version   int64
	ETag      string
	BodyJSON  string
	UpdatedAt int64
	UpdatedBy string
}

// ConfigDocNames are the four config_docs documents.
var ConfigDocNames = []string{"guardrails", "settings", "features", "mcp_aliases"}

// ConfigDocETag is the ETag of a document version: '"<version>"'.
func ConfigDocETag(version int64) string {
	return `"` + itoa64(version) + `"`
}

// ConfigDocGet returns one document, or a synthetic version 0 document (ETag
// "\"0\"", empty body) when it has never been written.
func (s *Store) ConfigDocGet(ctx context.Context, name string) (ConfigDoc, error) {
	var d ConfigDoc
	err := s.read.QueryRowContext(ctx,
		`SELECT name, version, etag, body_json, updated_at, COALESCE(updated_by,'') FROM config_docs WHERE name = ?`, name).
		Scan(&d.Name, &d.Version, &d.ETag, &d.BodyJSON, &d.UpdatedAt, &d.UpdatedBy)
	if err == sql.ErrNoRows {
		return ConfigDoc{Name: name, Version: 0, ETag: ConfigDocETag(0)}, nil
	}
	if err != nil {
		return ConfigDoc{}, convertError("select config_docs", err)
	}
	return d, nil
}

// ConfigDocPut writes bodyJSON with optimistic locking: expectedETag must equal
// the current ETag (read inside the same IMMEDIATE transaction). A mismatch is
// KindConflict (the domain maps it to 412 SV_REQ402).
func (s *Store) ConfigDocPut(ctx context.Context, name, bodyJSON, expectedETag, updatedBy string, now int64) (ConfigDoc, error) {
	var out ConfigDoc
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		var version int64
		var etag string
		qerr := tx.q.QueryRowContext(ctx, `SELECT version, etag FROM config_docs WHERE name = ?`, name).Scan(&version, &etag)
		if qerr == sql.ErrNoRows {
			version, etag = 0, ConfigDocETag(0)
		} else if qerr != nil {
			return convertError("select config_docs for update", qerr)
		}
		if etag != expectedETag {
			return storeErr(KindConflict, "etag mismatch")
		}
		next := version + 1
		nextETag := ConfigDocETag(next)
		if _, eerr := tx.q.ExecContext(ctx,
			`INSERT INTO config_docs (name, version, etag, body_json, updated_at, updated_by)
			 VALUES (?, ?, ?, ?, ?, ?)
			 ON CONFLICT(name) DO UPDATE SET version = excluded.version, etag = excluded.etag,
			   body_json = excluded.body_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			name, next, nextETag, bodyJSON, now, nullIfEmpty(updatedBy)); eerr != nil {
			return convertError("upsert config_docs", eerr)
		}
		out = ConfigDoc{Name: name, Version: next, ETag: nextETag, BodyJSON: bodyJSON, UpdatedAt: now, UpdatedBy: updatedBy}
		return nil
	})
	return out, err
}

// ---------------------------------------------------------------- stops

// Stop is one stops row. ExpiresAt 0 means no expiry; ReleasedAt 0 means not
// released.
type Stop struct {
	ID         string
	Scope      string
	TargetID   string
	Reason     string
	CreatedAt  int64
	CreatedBy  string
	ExpiresAt  int64
	ReleasedAt int64
	ReleasedBy string
}

// Stop scopes.
const (
	StopScopeAll       = "all"
	StopScopePrincipal = "principal"
	StopScopeNode      = "node"
	StopScopeGroup     = "group"
	StopScopeOperation = "operation"
)

// StopCreate inserts an emergency stop.
func (s *Store) StopCreate(ctx context.Context, st Stop) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO stops (id, scope, target_id, reason, created_at, created_by, expires_at, released_at, released_by)
			 VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
			st.ID, st.Scope, nullIfEmpty(st.TargetID), nullIfEmpty(st.Reason), st.CreatedAt, st.CreatedBy,
			nullIfZero(st.ExpiresAt)); err != nil {
			return convertError("insert stops", err)
		}
		return nil
	})
}

func scanStop(sc interface{ Scan(...any) error }) (Stop, error) {
	var st Stop
	var target, reason, relBy sql.NullString
	var expires, released sql.NullInt64
	if err := sc.Scan(&st.ID, &st.Scope, &target, &reason, &st.CreatedAt, &st.CreatedBy, &expires, &released, &relBy); err != nil {
		return Stop{}, err
	}
	st.TargetID = target.String
	st.Reason = reason.String
	st.ExpiresAt = expires.Int64
	st.ReleasedAt = released.Int64
	st.ReleasedBy = relBy.String
	return st, nil
}

const stopColumns = `id, scope, target_id, reason, created_at, created_by, expires_at, released_at, released_by`

// StopGet returns one stop or KindNotFound.
func (s *Store) StopGet(ctx context.Context, id string) (Stop, error) {
	st, err := scanStop(s.read.QueryRowContext(ctx, `SELECT `+stopColumns+` FROM stops WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return Stop{}, storeErr(KindNotFound, "stop not found")
	}
	if err != nil {
		return Stop{}, convertError("select stops", err)
	}
	return st, nil
}

// StopList returns stops ordered by created_at DESC. Unless includeInactive is
// set, released stops and stops whose expires_at has passed at now are left
// out.
func (s *Store) StopList(ctx context.Context, now int64, includeInactive bool) ([]Stop, error) {
	q := `SELECT ` + stopColumns + ` FROM stops`
	args := []any{}
	if !includeInactive {
		q += ` WHERE released_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`
		args = append(args, now)
	}
	q += ` ORDER BY created_at DESC, id DESC`
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, convertError("select stops", err)
	}
	defer rows.Close()
	var out []Stop
	for rows.Next() {
		st, serr := scanStop(rows)
		if serr != nil {
			return nil, convertError("scan stops", serr)
		}
		out = append(out, st)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate stops", err)
	}
	return out, nil
}

// StopsActive returns every stop that currently applies at now (not released,
// not expired).
func (s *Store) StopsActive(ctx context.Context, now int64) ([]Stop, error) {
	return s.StopList(ctx, now, false)
}

// StopRelease releases an active stop. It reports found=false when the stop
// does not exist and released=false when it was already released (or had
// expired). The released row is returned.
func (s *Store) StopRelease(ctx context.Context, id, by string, now int64) (st Stop, found bool, released bool, err error) {
	err = s.WithImmediateTx(ctx, func(tx *Tx) error {
		row, qerr := scanStop(tx.q.QueryRowContext(ctx, `SELECT `+stopColumns+` FROM stops WHERE id = ?`, id))
		if qerr == sql.ErrNoRows {
			return storeErr(KindNotFound, "stop not found")
		}
		if qerr != nil {
			return convertError("select stop", qerr)
		}
		found = true
		st = row
		if row.ReleasedAt != 0 || (row.ExpiresAt != 0 && row.ExpiresAt <= now) {
			return nil
		}
		if _, uerr := tx.q.ExecContext(ctx,
			`UPDATE stops SET released_at = ?, released_by = ? WHERE id = ? AND released_at IS NULL`, now, nullIfEmpty(by), id); uerr != nil {
			return convertError("release stop", uerr)
		}
		st.ReleasedAt, st.ReleasedBy = now, by
		released = true
		return nil
	})
	return st, found, released, err
}

// ---------------------------------------------------------------- guardrails

// Guardrail is one guardrails rule row.
type Guardrail struct {
	ID          string
	Kind        string
	Scope       string
	TargetID    string
	Pattern     string
	ActionsJSON string
	Priority    int
	Enabled     bool
	CreatedAt   int64
	UpdatedAt   int64
}

// Guardrail kinds and scopes.
const (
	GuardrailKindDenyPath    = "deny_path"
	GuardrailKindCommandRule = "command_rule"

	GuardrailScopeGlobal    = "global"
	GuardrailScopePrincipal = "principal"
	GuardrailScopeNode      = "node"
)

const guardrailColumns = `id, kind, scope, target_id, pattern, actions_json, priority, enabled, created_at, updated_at`

func scanGuardrail(sc interface{ Scan(...any) error }) (Guardrail, error) {
	var g Guardrail
	var target, actions sql.NullString
	var enabled int
	if err := sc.Scan(&g.ID, &g.Kind, &g.Scope, &target, &g.Pattern, &actions, &g.Priority, &enabled, &g.CreatedAt, &g.UpdatedAt); err != nil {
		return Guardrail{}, err
	}
	g.TargetID, g.ActionsJSON, g.Enabled = target.String, actions.String, enabled != 0
	return g, nil
}

// GuardrailList returns every rule ordered by priority then creation time.
func (s *Store) GuardrailList(ctx context.Context) ([]Guardrail, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT `+guardrailColumns+` FROM guardrails ORDER BY priority DESC, created_at, id`)
	if err != nil {
		return nil, convertError("select guardrails", err)
	}
	defer rows.Close()
	var out []Guardrail
	for rows.Next() {
		g, serr := scanGuardrail(rows)
		if serr != nil {
			return nil, convertError("scan guardrails", serr)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate guardrails", err)
	}
	return out, nil
}

// GuardrailGet returns one rule or KindNotFound.
func (s *Store) GuardrailGet(ctx context.Context, id string) (Guardrail, error) {
	g, err := scanGuardrail(s.read.QueryRowContext(ctx, `SELECT `+guardrailColumns+` FROM guardrails WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return Guardrail{}, storeErr(KindNotFound, "guardrail not found")
	}
	if err != nil {
		return Guardrail{}, convertError("select guardrail", err)
	}
	return g, nil
}

// GuardrailCreate inserts a rule.
func (s *Store) GuardrailCreate(ctx context.Context, g Guardrail) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		if _, err := tx.q.ExecContext(ctx,
			`INSERT INTO guardrails (id, kind, scope, target_id, pattern, actions_json, priority, enabled, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			g.ID, g.Kind, g.Scope, nullIfEmpty(g.TargetID), g.Pattern, nullIfEmpty(g.ActionsJSON), g.Priority,
			boolToInt(g.Enabled), g.CreatedAt, g.UpdatedAt); err != nil {
			return convertError("insert guardrails", err)
		}
		return nil
	})
}

// GuardrailUpdate replaces a rule. It reports found=false when the id is
// unknown.
func (s *Store) GuardrailUpdate(ctx context.Context, g Guardrail) (bool, error) {
	var found bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		res, err := tx.q.ExecContext(ctx,
			`UPDATE guardrails SET kind = ?, scope = ?, target_id = ?, pattern = ?, actions_json = ?, priority = ?,
			   enabled = ?, updated_at = ? WHERE id = ?`,
			g.Kind, g.Scope, nullIfEmpty(g.TargetID), g.Pattern, nullIfEmpty(g.ActionsJSON), g.Priority,
			boolToInt(g.Enabled), g.UpdatedAt, g.ID)
		if err != nil {
			return convertError("update guardrails", err)
		}
		n, _ := res.RowsAffected()
		found = n == 1
		return nil
	})
	return found, err
}

// GuardrailDelete removes a rule. It reports found=false when the id is
// unknown.
func (s *Store) GuardrailDelete(ctx context.Context, id string) (bool, error) {
	var found bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		res, err := tx.q.ExecContext(ctx, `DELETE FROM guardrails WHERE id = ?`, id)
		if err != nil {
			return convertError("delete guardrails", err)
		}
		n, _ := res.RowsAffected()
		found = n == 1
		return nil
	})
	return found, err
}
