package store

import "context"

// Event stream SQL (moved from internal/events by PR-E2). Statements are
// constants with bound parameters only; every query on the events domain is
// exposed as a typed repository method below.
const (
	sqlEvStateSelect = `SELECT stream_epoch, min_retained_seq, last_seq, updated_at FROM stream_state WHERE id = 1`

	sqlEvStateInsert = `INSERT INTO stream_state (id, stream_epoch, min_retained_seq, last_seq, updated_at)
VALUES (1, ?, 0, 0, ?)`

	sqlEvEventInsert = `INSERT INTO events (seq, stream_epoch, type, visibility_json, payload_json, created_at)
VALUES (?, ?, ?, ?, ?, ?)`

	sqlEvStateBumpLastSeq = `UPDATE stream_state SET last_seq = ?, updated_at = ? WHERE id = 1`

	sqlEvEventsAfter = `SELECT seq, stream_epoch, type, visibility_json, payload_json, created_at
FROM events WHERE seq > ? ORDER BY seq ASC LIMIT ?`

	sqlEvCursorUpsert = `INSERT INTO event_cursors (principal_id, last_seq, stream_epoch)
VALUES (?, ?, ?)
ON CONFLICT(principal_id) DO UPDATE SET last_seq = excluded.last_seq, stream_epoch = excluded.stream_epoch`

	sqlEvCursorSelect = `SELECT last_seq, COALESCE(stream_epoch, '') FROM event_cursors WHERE principal_id = ?`

	sqlEvPruneMaxSeq = `SELECT COALESCE(MAX(seq), 0) FROM events
WHERE (? > 0 AND seq < ?) OR (? > 0 AND created_at < ?)`

	sqlEvPruneDelete = `DELETE FROM events
WHERE (? > 0 AND seq < ?) OR (? > 0 AND created_at < ?)`

	sqlEvCountEvents = `SELECT COUNT(*) FROM events`

	sqlEvCountByType = `SELECT COUNT(*) FROM events WHERE type = ?`

	sqlEvRetentionBoundary = `SELECT seq FROM events ORDER BY seq DESC LIMIT 1 OFFSET ?`

	sqlEvStateSetMinRetained = `UPDATE stream_state SET min_retained_seq = ?, updated_at = ? WHERE id = 1`

	sqlEvStateRotate = `UPDATE stream_state SET stream_epoch = ?, min_retained_seq = ?, updated_at = ? WHERE id = 1`

	sqlEvEventsByType = `SELECT seq, stream_epoch, type, visibility_json, payload_json, created_at
FROM events WHERE type = ? ORDER BY seq ASC`

	sqlEvSchemaEventsDesc = `SELECT seq, stream_epoch, type, visibility_json, payload_json, created_at
FROM events WHERE type = 'schema.changed' ORDER BY seq DESC LIMIT ?`
)

// EventStreamStateGet scans the single stream_state row into dest. It
// returns found=false when the row has not been created yet.
func (r *DomainRead) EventStreamStateGet(ctx context.Context, dest ...any) (bool, error) {
	return r.queryRow(ctx, sqlEvStateSelect, nil, dest...)
}

// EventStreamStateGet scans the single stream_state row inside the write
// transaction. It returns found=false when the row has not been created yet.
func (t *DomainTx) EventStreamStateGet(ctx context.Context, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlEvStateSelect, nil, dest...)
}

// EventStreamStateInsert creates the single stream_state row.
func (t *DomainTx) EventStreamStateInsert(ctx context.Context, epoch string, now int64) (int64, error) {
	return t.exec(ctx, sqlEvStateInsert, epoch, now)
}

// EventAppend inserts one event row at seq.
func (t *DomainTx) EventAppend(ctx context.Context, seq int64, streamEpoch, typ, visibilityJSON, payloadJSON string, now int64) (int64, error) {
	return t.exec(ctx, sqlEvEventInsert, seq, streamEpoch, typ, visibilityJSON, payloadJSON, now)
}

// EventStreamStateBumpLastSeq advances stream_state.last_seq.
func (t *DomainTx) EventStreamStateBumpLastSeq(ctx context.Context, seq, now int64) (int64, error) {
	return t.exec(ctx, sqlEvStateBumpLastSeq, seq, now)
}

// EventListAfter streams events with seq > after in ascending order.
func (r *DomainRead) EventListAfter(ctx context.Context, after int64, limit int, fn func(scan func(dest ...any) error) error) error {
	return r.query(ctx, sqlEvEventsAfter, []any{after, limit}, fn)
}

// EventCursorUpsert records the last served seq of a principal.
func (t *DomainTx) EventCursorUpsert(ctx context.Context, principalID string, lastSeq int64, epoch string) (int64, error) {
	return t.exec(ctx, sqlEvCursorUpsert, principalID, lastSeq, epoch)
}

// EventCursorGet scans the stored cursor of principalID.
func (r *DomainRead) EventCursorGet(ctx context.Context, principalID string, dest ...any) (bool, error) {
	return r.queryRow(ctx, sqlEvCursorSelect, []any{principalID}, dest...)
}

// EventPruneMaxSeq scans the highest seq that the prune predicate selects.
func (t *DomainTx) EventPruneMaxSeq(ctx context.Context, countLimit, ageLimit int64, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlEvPruneMaxSeq, []any{countLimit, countLimit, ageLimit, ageLimit}, dest...)
}

// EventPruneDelete deletes the events selected by the prune predicate.
func (t *DomainTx) EventPruneDelete(ctx context.Context, countLimit, ageLimit int64) (int64, error) {
	return t.exec(ctx, sqlEvPruneDelete, countLimit, countLimit, ageLimit, ageLimit)
}

// EventCountAll scans COUNT(*) of the events table.
func (r *DomainRead) EventCountAll(ctx context.Context, dest ...any) (bool, error) {
	return r.queryRow(ctx, sqlEvCountEvents, nil, dest...)
}

// EventCountAll scans COUNT(*) of the events table inside the write
// transaction.
func (t *DomainTx) EventCountAll(ctx context.Context, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlEvCountEvents, nil, dest...)
}

// EventCountByType scans COUNT(*) of events of one type.
func (r *DomainRead) EventCountByType(ctx context.Context, typ string, dest ...any) (bool, error) {
	return r.queryRow(ctx, sqlEvCountByType, []any{typ}, dest...)
}

// EventRetentionBoundary scans the seq at the given OFFSET from the newest
// event. It returns found=false when the offset is past the end.
func (t *DomainTx) EventRetentionBoundary(ctx context.Context, offset int64, dest ...any) (bool, error) {
	return t.queryRow(ctx, sqlEvRetentionBoundary, []any{offset}, dest...)
}

// EventStreamStateSetMinRetained raises stream_state.min_retained_seq.
func (t *DomainTx) EventStreamStateSetMinRetained(ctx context.Context, minRetained, now int64) (int64, error) {
	return t.exec(ctx, sqlEvStateSetMinRetained, minRetained, now)
}

// EventStreamStateRotate updates stream_state.stream_epoch and
// min_retained_seq.
func (t *DomainTx) EventStreamStateRotate(ctx context.Context, epoch string, minRetained, now int64) (int64, error) {
	return t.exec(ctx, sqlEvStateRotate, epoch, minRetained, now)
}

// EventListByType streams every retained event of one type in seq order.
func (r *DomainRead) EventListByType(ctx context.Context, typ string, fn func(scan func(dest ...any) error) error) error {
	return r.query(ctx, sqlEvEventsByType, []any{typ}, fn)
}

// EventListSchemaChangedDesc streams schema.changed events newest first.
func (r *DomainRead) EventListSchemaChangedDesc(ctx context.Context, limit int, fn func(scan func(dest ...any) error) error) error {
	return r.query(ctx, sqlEvSchemaEventsDesc, []any{limit}, fn)
}
