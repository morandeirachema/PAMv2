package pgstore

import (
	"context"
)

// --- settings (Phase 22) ---

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	if err := s.pool.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, key).Scan(&v); err != nil {
		return "", mapErr(err)
	}
	return v, nil
}

// PutSetting is an upsert: the last writer wins, which is the semantics a
// cluster-wide switch needs (the most recent human decision holds).
func (s *Store) PutSetting(ctx context.Context, key, value string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return mapErr(err)
}
