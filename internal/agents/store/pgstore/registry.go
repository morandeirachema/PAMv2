package pgstore

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// --- agent registry (Phase 19) ---

func (s *Store) UpdateAgentKeyContext(ctx context.Context, id int64, purpose, kind, environment string) error {
	return affected(s.pool.Exec(ctx, `UPDATE agent_keys SET purpose = $2, kind = $3, environment = $4 WHERE id = $1`, id, purpose, kind, environment))
}

func (s *Store) SetAgentKeyOwner(ctx context.Context, id int64, owner string) error {
	return affected(s.pool.Exec(ctx, `UPDATE agent_keys SET owner = $2 WHERE id = $1`, id, owner))
}

// RetireAgentKey marks the row, replaces the token hash with the sentinel and
// deletes the agent's grants in one transaction, so no replica can observe a
// retired agent that still holds a grant.
func (s *Store) RetireAgentKey(ctx context.Context, id int64, at time.Time) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var name string
	err = tx.QueryRow(ctx, `UPDATE agent_keys SET retired_at = $2, disabled = true, token_hash = $3
		WHERE id = $1 AND retired_at IS NULL RETURNING name`, id, at.UTC(), store.RetiredTokenHash(id)).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		// Either no such key or already retired: tell them apart.
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM agent_keys WHERE id = $1)`, id).Scan(&exists); err != nil {
			return 0, err
		}
		if exists {
			return 0, store.ErrConflict
		}
		return 0, store.ErrNotFound
	}
	if err != nil {
		return 0, mapErr(err)
	}
	var removed int64
	if !s.elsewhere.Load() { // else the agents' grants are the server's (inventory.Over)
		tag, err := tx.Exec(ctx, `DELETE FROM target_grants WHERE agent = $1`, name)
		if err != nil {
			return 0, err
		}
		removed = tag.RowsAffected()
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return int(removed), nil
}
