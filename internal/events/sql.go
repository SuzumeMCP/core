package events

// Constant SQL text owned by this package (executed through
// store.DomainTx / store.DomainRead; database/sql stays inside internal/store).
const (
	sqlStateSelect = `SELECT stream_epoch, min_retained_seq, last_seq, updated_at FROM stream_state WHERE id = 1`

	sqlStateInsert = `INSERT INTO stream_state (id, stream_epoch, min_retained_seq, last_seq, updated_at)
VALUES (1, ?, 0, 0, ?)`

	sqlEventInsert = `INSERT INTO events (seq, stream_epoch, type, visibility_json, payload_json, created_at)
VALUES (?, ?, ?, ?, ?, ?)`

	sqlStateBumpLastSeq = `UPDATE stream_state SET last_seq = ?, updated_at = ? WHERE id = 1`

	sqlEventsAfter = `SELECT seq, stream_epoch, type, visibility_json, payload_json, created_at
FROM events WHERE seq > ? ORDER BY seq ASC LIMIT ?`

	sqlCursorUpsert = `INSERT INTO event_cursors (principal_id, last_seq, stream_epoch)
VALUES (?, ?, ?)
ON CONFLICT(principal_id) DO UPDATE SET last_seq = excluded.last_seq, stream_epoch = excluded.stream_epoch`

	sqlCursorSelect = `SELECT last_seq, COALESCE(stream_epoch, '') FROM event_cursors WHERE principal_id = ?`

	sqlPruneMaxSeq = `SELECT COALESCE(MAX(seq), 0) FROM events
WHERE (? > 0 AND seq < ?) OR (? > 0 AND created_at < ?)`

	sqlPruneDelete = `DELETE FROM events
WHERE (? > 0 AND seq < ?) OR (? > 0 AND created_at < ?)`

	sqlCountEvents = `SELECT COUNT(*) FROM events`

	sqlCountByType = `SELECT COUNT(*) FROM events WHERE type = ?`

	sqlRetentionBoundary = `SELECT seq FROM events ORDER BY seq DESC LIMIT 1 OFFSET ?`

	sqlStateSetMinRetained = `UPDATE stream_state SET min_retained_seq = ?, updated_at = ? WHERE id = 1`

	sqlStateRotate = `UPDATE stream_state SET stream_epoch = ?, min_retained_seq = ?, updated_at = ? WHERE id = 1`

	sqlEventsByType = `SELECT seq, stream_epoch, type, visibility_json, payload_json, created_at
FROM events WHERE type = ? ORDER BY seq ASC`

	sqlSchemaEventsDesc = `SELECT seq, stream_epoch, type, visibility_json, payload_json, created_at
FROM events WHERE type = 'schema.changed' ORDER BY seq DESC LIMIT ?`
)
