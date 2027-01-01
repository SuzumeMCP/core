package store

import (
	"context"
	"strings"
)

// System log view for GET /console/v0/logs: the union of the two persisted
// log sources already stored by the server:
//
//   - job_events rows with type = 'log' (logs streamed by a Node job),
//   - node_events rows with type = 'log' (non-job log notifications from
//     POST /node/v0/events).
//
// No new table or migration is introduced; both sources are read through the
// existing indexes with bound parameters only.

const (
	// defaultSystemLogLimit is used when SystemLogQuery.Limit is <= 0.
	defaultSystemLogLimit = 100
	// maxSystemLogLimit is the hard upper bound; larger requests are clamped.
	maxSystemLogLimit = 500
)

// SystemLogQuery filters the combined system log. Empty strings and zero
// values mean "no filter". Source is "", "job" or "node".
type SystemLogQuery struct {
	Source string
	NodeID string
	JobID  string
	Since  int64 // inclusive Unix seconds; 0 = unset
	Until  int64 // inclusive Unix seconds; 0 = unset
	Limit  int   // default 100, clamped to at most 500
}

// SystemLogRow is one persisted log row from either source.
type SystemLogRow struct {
	Source    string // "job" or "node"
	NodeID    string
	JobID     string
	Seq       int64  // job_events.seq; 0 for node_events
	EventID   string // node_events.event_id; "" for job_events
	Stream    string // job_events.stream; "" for node_events
	Encoding  string // job_events.encoding ("utf8"/"base64")
	Charset   string
	Data      []byte // log message bytes (job) or payload JSON (node)
	MetaJSON  string
	CreatedAt int64
}

const (
	sqlSystemLogJobSelect = `SELECT 'job' AS source, j.node_id AS node_id, je.job_id AS job_id, je.seq AS seq,
		'' AS event_id, COALESCE(je.stream,'') AS stream, je.encoding AS encoding,
		COALESCE(je.charset,'') AS charset, je.data AS data, COALESCE(je.meta_json,'') AS meta_json,
		je.created_at AS created_at
		FROM job_events je JOIN jobs j ON j.id = je.job_id
		WHERE je.type = 'log'`

	sqlSystemLogNodeSelect = `SELECT 'node' AS source, ne.node_id AS node_id, '' AS job_id, 0 AS seq,
		ne.event_id AS event_id, '' AS stream, 'utf8' AS encoding, '' AS charset,
		ne.payload_json AS data, '' AS meta_json, ne.created_at AS created_at
		FROM node_events ne
		WHERE ne.type = 'log'`

	sqlSystemLogOrder = ` ORDER BY created_at DESC, source ASC, node_id ASC, job_id DESC, seq DESC, event_id DESC LIMIT ?`
)

// ListSystemLogs returns system log rows newest first, at most Limit rows
// (default 100, clamped to 500).
func (s *Store) ListSystemLogs(ctx context.Context, q SystemLogQuery) ([]SystemLogRow, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = defaultSystemLogLimit
	}
	if limit > maxSystemLogLimit {
		limit = maxSystemLogLimit
	}
	var parts []string
	args := make([]any, 0, 16)

	// Node events carry no job id, so a job_id filter excludes that source.
	includeJob := q.Source != "node"
	includeNode := q.Source != "job" && q.JobID == ""
	if includeJob {
		part := sqlSystemLogJobSelect
		if q.NodeID != "" {
			part += ` AND j.node_id = ?`
			args = append(args, q.NodeID)
		}
		if q.JobID != "" {
			part += ` AND je.job_id = ?`
			args = append(args, q.JobID)
		}
		if q.Since > 0 {
			part += ` AND je.created_at >= ?`
			args = append(args, q.Since)
		}
		if q.Until > 0 {
			part += ` AND je.created_at <= ?`
			args = append(args, q.Until)
		}
		parts = append(parts, part)
	}
	if includeNode {
		part := sqlSystemLogNodeSelect
		if q.NodeID != "" {
			part += ` AND ne.node_id = ?`
			args = append(args, q.NodeID)
		}
		if q.Since > 0 {
			part += ` AND ne.created_at >= ?`
			args = append(args, q.Since)
		}
		if q.Until > 0 {
			part += ` AND ne.created_at <= ?`
			args = append(args, q.Until)
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return []SystemLogRow{}, nil
	}
	query := strings.Join(parts, " UNION ALL ") + sqlSystemLogOrder
	args = append(args, limit)

	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, convertError("select system logs", err)
	}
	defer rows.Close()
	out := make([]SystemLogRow, 0, limit)
	for rows.Next() {
		var r SystemLogRow
		var charset, meta string
		var stream, encoding, eventID string
		if err := rows.Scan(&r.Source, &r.NodeID, &r.JobID, &r.Seq, &eventID,
			&stream, &encoding, &charset, &r.Data, &meta, &r.CreatedAt); err != nil {
			return nil, convertError("scan system logs", err)
		}
		r.EventID = eventID
		r.Stream = stream
		r.Encoding = encoding
		r.Charset = charset
		r.MetaJSON = meta
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, convertError("iterate system logs", err)
	}
	return out, nil
}
