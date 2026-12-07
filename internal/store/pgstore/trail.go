package pgstore

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/auditchain"
)

// The one trail (store.TrailStore, PAMv2's Phase 6): the audit rows of chain
// 2, written under the same lock as the keyed chain before it, so that no two
// writers, in one process or several, can fork it.

// SetTrail makes every AppendAudit a row of the one trail, chained by c.
func (s *PGStore) SetTrail(c *auditchain.Chain) { s.trail.Store(c) }

const trailCols = `id, ts, actor, on_behalf_of, action, detail, scope, session_id, client, prev_hash, hmac`

func scanTrail(row pgx.CollectableRow) (auditchain.Event, error) {
	var e auditchain.Event
	err := row.Scan(&e.ID, &e.TS, &e.Actor, &e.OnBehalfOf, &e.Action, &e.Detail, &e.Scope, &e.SessionID, &e.Client, &e.PrevHash, &e.HMAC)
	return e, err
}

// AppendChainLinked writes the row link makes of the trail's head, in one
// transaction under the append lock.
func (s *PGStore) AppendChainLinked(ctx context.Context, link func(head *auditchain.Event) auditchain.Event) (auditchain.Event, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return auditchain.Event{}, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditChainLockKey); err != nil {
		return auditchain.Event{}, err
	}
	var head *auditchain.Event
	rows, err := tx.Query(ctx, `SELECT `+trailCols+` FROM audit_events WHERE chain = 2 ORDER BY id DESC LIMIT 1`)
	if err != nil {
		return auditchain.Event{}, err
	}
	h, err := pgx.CollectOneRow(rows, scanTrail)
	switch {
	case err == nil:
		head = &h
	case !errors.Is(err, pgx.ErrNoRows):
		return auditchain.Event{}, err
	}
	ev := link(head)
	if err := tx.QueryRow(ctx,
		`INSERT INTO audit_events (actor, on_behalf_of, action, detail, scope, session_id, client, prev_hash, hmac, chain)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 2) RETURNING id, ts`,
		ev.Actor, ev.OnBehalfOf, ev.Action, ev.Detail, ev.Scope, ev.SessionID, ev.Client, ev.PrevHash, ev.HMAC,
	).Scan(&ev.ID, &ev.TS); err != nil {
		return auditchain.Event{}, err
	}
	return ev, tx.Commit(ctx)
}

// ListChainAfter reads the trail's rows after an id, in id order.
func (s *PGStore) ListChainAfter(ctx context.Context, afterID int64, limit int) ([]auditchain.Event, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+trailCols+` FROM audit_events WHERE chain = 2 AND id > $1 ORDER BY id LIMIT $2`,
		afterID, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanTrail)
}

// GetChainHead reads the trail's last row.
func (s *PGStore) GetChainHead(ctx context.Context) (*auditchain.Event, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+trailCols+` FROM audit_events WHERE chain = 2 ORDER BY id DESC LIMIT 1`)
	if err != nil {
		return nil, err
	}
	h, err := pgx.CollectOneRow(rows, scanTrail)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &h, nil
}
