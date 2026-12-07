package pgstore

import (
	"context"
	"time"
)

// --- modern runs (Phase 55) ---

// TouchModernRun is one statement: the conflict takes the row's lock, so two
// replicas touching one key at once agree on the run the first one wrote.
func (s *Store) TouchModernRun(ctx context.Context, key, fresh string, now time.Time, idle time.Duration) (string, error) {
	var run string
	err := s.pool.QueryRow(ctx, `INSERT INTO modern_runs (run_key, run_id, last_at) VALUES ($1, $2, $3)
ON CONFLICT (run_key) DO UPDATE SET
    run_id  = CASE WHEN modern_runs.last_at > $4 THEN modern_runs.run_id ELSE EXCLUDED.run_id END,
    last_at = GREATEST(modern_runs.last_at, EXCLUDED.last_at)
RETURNING run_id`, key, fresh, now.UTC(), now.Add(-idle).UTC()).Scan(&run)
	return run, mapErr(err)
}

func (s *Store) SweepModernRuns(ctx context.Context, before time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM modern_runs WHERE last_at < $1`, before.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}
