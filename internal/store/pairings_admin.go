package store

import (
	"context"
	"database/sql"
)

// PairingList returns pairings ordered by created_at DESC. status "" lists
// every status; otherwise only that status ("committed", "revealed",
// "approved", "denied", "expired", "discarded"). limit <= 0 means 200 (max
// 500).
func (s *Store) PairingList(ctx context.Context, status string, limit int) ([]Pairing, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `SELECT ` + pairingColumns + ` FROM node_pairings`
	args := []any{}
	if status != "" {
		q += ` WHERE status = ?`
		args = append(args, status)
	}
	q += ` ORDER BY created_at DESC, pairing_id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, convertError("select node_pairings", err)
	}
	defer rows.Close()
	var out []Pairing
	for rows.Next() {
		var p Pairing
		if serr := rows.Scan(&p.PairingID, &p.NodeCommit, &p.NodeKey, &p.NodeNonce, &p.ServerNonce,
			&p.ServerKeyID, &p.Status, &p.Mismatches, &p.IPHash, &p.CreatedAt, &p.ExpiresAt,
			&p.RevealedAt, &p.DecidedAt, &p.DecidedBy, &p.NodeID,
			&p.Name, &p.Platform, &p.Software, &p.Host, &p.TagsJSON); serr != nil {
			if serr == sql.ErrNoRows {
				continue
			}
			return nil, convertError("scan node_pairings", serr)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate node_pairings", err)
	}
	return out, nil
}
