package store

import "context"

// RateCounterIncrement atomically increments the fixed-window counter row
// (bucket, windowStart) in rate_counters and returns the new count. It is the
// shared primitive for domain rate limits (Board posts/mail, DAV Basic
// authentication failures) that run outside one domain transaction.
func (s *Store) RateCounterIncrement(ctx context.Context, bucket string, windowStart int64) (int64, error) {
	var count int64
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		if err := tx.active(); err != nil {
			return err
		}
		row := tx.q.QueryRowContext(ctx,
			`INSERT INTO rate_counters (bucket, window_start, count) VALUES (?, ?, 1)
			 ON CONFLICT(bucket, window_start) DO UPDATE SET count = count + 1
			 RETURNING count`, bucket, windowStart)
		if e := row.Scan(&count); e != nil {
			return convertError("rate counter increment", e)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}
