package pgstore

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// Rewrap walks the four tables that hold vault envelopes inside ONE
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

	// Once the inventory moved (PAMv2's Phase 5) the credentials are the
	// server's, and inventory.Over walks them there.
	if !s.elsewhere.Load() {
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
	}

	rows, err := tx.Query(ctx, `SELECT name, value FROM public.key_material ORDER BY name FOR UPDATE`)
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
			if _, err := tx.Exec(ctx, `UPDATE public.key_material SET value = $2 WHERE name = $1`, it.Name, tok); err != nil {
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

	// Retained results (Phase 32) can be the largest table, so they are read
	// in pages by key inside the same transaction, each page locked and fully
	// read before it is written.
	const page = 500
	last := ""
	for {
		rows, err := tx.Query(ctx, `SELECT call_id, session_id, sealed FROM call_results WHERE call_id > $1 ORDER BY call_id LIMIT $2 FOR UPDATE`, last, page)
		if err != nil {
			return err
		}
		results, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.RewrapItem, error) {
			it := store.RewrapItem{Kind: store.RewrapCallResult}
			err := r.Scan(&it.CallID, &it.SessionID, &it.Token)
			return it, err
		})
		if err != nil {
			return err
		}
		for _, it := range results {
			tok, changed, err := visit(it)
			if err != nil {
				return err
			}
			if changed {
				if _, err := tx.Exec(ctx, `UPDATE call_results SET sealed = $2 WHERE call_id = $1`, it.CallID, tok); err != nil {
					return err
				}
			}
			last = it.CallID
		}
		if len(results) < page {
			break
		}
	}
	return tx.Commit(ctx)
}

// VaultTokens reads every vault envelope with plain SELECTs: no transaction,
// no FOR UPDATE, nothing written, so the start-up check of a restarting
// replica never blocks the live ones (gap G48). Rows are read in pages by key
// so a large outcome history is never held in memory at once.
func (s *Store) VaultTokens(ctx context.Context, fn func(item store.RewrapItem) error) error {
	const page = 500
	visit := func(it store.RewrapItem) error {
		if it.Token == "" {
			return nil
		}
		return fn(it)
	}
	var lastID int64
	// Once the inventory moved the credentials are the server's: inventory.Over visits them.
	for !s.elsewhere.Load() {
		rows, err := s.pool.Query(ctx, `SELECT id, target_id, secret_enc FROM credentials WHERE id > $1 ORDER BY id LIMIT $2`, lastID, page)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.RewrapItem, error) {
			it := store.RewrapItem{Kind: store.RewrapCredential}
			err := r.Scan(&it.ID, &it.TargetID, &it.Token)
			return it, err
		})
		if err != nil {
			return err
		}
		for _, it := range items {
			if err := visit(it); err != nil {
				return err
			}
			lastID = it.ID
		}
		if len(items) < page {
			break
		}
	}
	for _, q := range []struct{ kind, sql string }{
		{store.RewrapKeyMaterial, `SELECT name, value FROM public.key_material WHERE name > $1 ORDER BY name LIMIT $2`},
		{store.RewrapCallOutcome, `SELECT call_id, sealed FROM call_outcomes WHERE call_id > $1 ORDER BY call_id LIMIT $2`},
	} {
		last := ""
		for {
			rows, err := s.pool.Query(ctx, q.sql, last, page)
			if err != nil {
				return err
			}
			items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.RewrapItem, error) {
				it := store.RewrapItem{Kind: q.kind}
				var key string
				err := r.Scan(&key, &it.Token)
				if q.kind == store.RewrapKeyMaterial {
					it.Name = key
				} else {
					it.CallID = key
				}
				return it, err
			})
			if err != nil {
				return err
			}
			for _, it := range items {
				if err := visit(it); err != nil {
					return err
				}
				last = it.Name + it.CallID
			}
			if len(items) < page {
				break
			}
		}
	}
	last := ""
	for {
		rows, err := s.pool.Query(ctx, `SELECT call_id, session_id, sealed FROM call_results WHERE call_id > $1 ORDER BY call_id LIMIT $2`, last, page)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.RewrapItem, error) {
			it := store.RewrapItem{Kind: store.RewrapCallResult}
			err := r.Scan(&it.CallID, &it.SessionID, &it.Token)
			return it, err
		})
		if err != nil {
			return err
		}
		for _, it := range items {
			if err := visit(it); err != nil {
				return err
			}
			last = it.CallID
		}
		if len(items) < page {
			break
		}
	}
	return nil
}
