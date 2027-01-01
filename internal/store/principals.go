package store

import (
	"context"
	"database/sql"
)

// GetPrincipalByName returns the non-node principal with the given name or
// KindNotFound. ux_principals_name makes the name unique among non-node rows.
func (s *Store) GetPrincipalByName(ctx context.Context, name string) (Principal, error) {
	p, err := scanPrincipal(s.read.QueryRowContext(ctx,
		`SELECT `+principalColumns+` FROM principals WHERE name = ? AND kind != 'node'`, name))
	if err != nil {
		if err == sql.ErrNoRows {
			return Principal{}, storeErr(KindNotFound, "principal not found")
		}
		return Principal{}, convertError("select principals", err)
	}
	return p, nil
}

// ListConsoleAdmins returns every principal flagged as a Console administrator,
// ordered by created_at then id.
func (s *Store) ListConsoleAdmins(ctx context.Context) ([]Principal, error) {
	rows, err := s.read.QueryContext(ctx,
		`SELECT `+principalColumns+` FROM principals WHERE is_console_admin = 1 ORDER BY created_at, id`)
	if err != nil {
		return nil, convertError("select principals", err)
	}
	defer rows.Close()
	var out []Principal
	for rows.Next() {
		p, serr := scanPrincipal(rows)
		if serr != nil {
			return nil, convertError("scan principals", serr)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate principals", err)
	}
	return out, nil
}

// CountActiveConsoleAdmins counts active (status='active') Console admins.
func (s *Store) CountActiveConsoleAdmins(ctx context.Context) (int64, error) {
	var n int64
	if err := s.read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM principals WHERE is_console_admin = 1 AND status = 'active'`).Scan(&n); err != nil {
		return 0, convertError("count principals", err)
	}
	return n, nil
}
