package pgstore

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamvmcp/internal/store"
)

// Rewrap walks the three tables that hold vault envelopes inside ONE
// transaction, rows locked, so a failure anywhere rolls every rewrite back and
// a mixed state (some tokens under the new key, some under the old) can never
// be committed. Each table is read in full before it is written: pgx cannot
// run an UPDATE while a result set is still open on the same connection.
func (s *Store) Rewrap(ctx context.Context, fn func(item store.RewrapItem) (string, error)) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	visit := func(item store.RewrapItem) (string, bool, error) {
		if item.Token == "" {
			return "", false, nil
		}
		tok, err := fn(item)
		if err != nil {
			return "", false, err
		}
		return tok, tok != item.Token, nil
	}

	rows, err := tx.Query(ctx, `SELECT id, target_id, secret_enc FROM credentials ORDER BY id FOR UPDATE`)
	if err != nil {
		return err
	}
	creds, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.RewrapItem, error) {
		it := store.RewrapItem{Kind: store.RewrapCredential}
		err := r.Scan(&it.ID, &it.TargetID, &it.Token)
		return it, err
	})
	if err != nil {
		return err
	}
	for _, it := range creds {
		tok, changed, err := visit(it)
		if err != nil {
			return err
		}
		if changed {
			if _, err := tx.Exec(ctx, `UPDATE credentials SET secret_enc = $2 WHERE id = $1`, it.ID, tok); err != nil {
				return err
			}
		}
	}

	rows, err = tx.Query(ctx, `SELECT name, value FROM key_material ORDER BY name FOR UPDATE`)
	if err != nil {
		return err
	}
	keys, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.RewrapItem, error) {
		it := store.RewrapItem{Kind: store.RewrapKeyMaterial}
		err := r.Scan(&it.Name, &it.Token)
		return it, err
	})
	if err != nil {
		return err
	}
	for _, it := range keys {
		tok, changed, err := visit(it)
		if err != nil {
			return err
		}
		if changed {
			if _, err := tx.Exec(ctx, `UPDATE key_material SET value = $2 WHERE name = $1`, it.Name, tok); err != nil {
				return err
			}
		}
	}

	rows, err = tx.Query(ctx, `SELECT call_id, sealed FROM call_outcomes ORDER BY call_id FOR UPDATE`)
	if err != nil {
		return err
	}
	outcomes, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.RewrapItem, error) {
		it := store.RewrapItem{Kind: store.RewrapCallOutcome}
		err := r.Scan(&it.CallID, &it.Token)
		return it, err
	})
	if err != nil {
		return err
	}
	for _, it := range outcomes {
		tok, changed, err := visit(it)
		if err != nil {
			return err
		}
		if changed {
			if _, err := tx.Exec(ctx, `UPDATE call_outcomes SET sealed = $2 WHERE call_id = $1`, it.CallID, tok); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}
