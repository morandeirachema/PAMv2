package pgstore

import (
	"context"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- settings (Phase 22) ---

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	if err := s.pool.QueryRow(ctx, `SELECT value FROM public.settings WHERE key = $1`, key).Scan(&v); err != nil {
		return "", mapErr(err)
	}
	return v, nil
}

// PutSetting is an upsert: the last writer wins, which is the semantics a
// cluster-wide switch needs (the most recent human decision holds).
func (s *Store) PutSetting(ctx context.Context, key, value string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO public.settings (key, value, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return mapErr(err)
}

// SwapSetting is one conditional statement, so of two replicas swapping from
// the same value exactly one wins (gap G43).
func (s *Store) SwapSetting(ctx context.Context, key, old, value string) error {
	var tag pgconn.CommandTag
	var err error
	if old == "" {
		tag, err = s.pool.Exec(ctx, `INSERT INTO public.settings (key, value, updated_at) VALUES ($1, $2, now()) ON CONFLICT (key) DO NOTHING`, key, value)
	} else {
		tag, err = s.pool.Exec(ctx, `UPDATE public.settings SET value = $3, updated_at = now() WHERE key = $1 AND value = $2`, key, old, value)
	}
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrConflict
	}
	return nil
}
