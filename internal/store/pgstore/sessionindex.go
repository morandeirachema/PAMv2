package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
)

// The index of sessions and runs (PAMv2's Phase 17, migration 0093). Every
// append applies its row here in its own transaction, under the trail's
// advisory lock, and moves session_index_state.through; Open applies whatever
// rows lie past it, which builds the index from a trail written before.

// applyIndex applies one trail row to the index and moves its high-water mark.
func applyIndex(ctx context.Context, tx pgx.Tx, ev store.AuditEvent) error {
	c := store.SessionChangeOf(ev)
	var err error
	switch c.Kind {
	case store.ChangeOpen:
		_, err = tx.Exec(ctx, `INSERT INTO session_index (kind, actor, target, protocol, started_at, outcome, first_event_id, last_event_id)
			VALUES ('person', $1, $2, $3, $4, 'open', $5, $5)`, c.Actor, c.Target, c.Protocol, c.At, c.EventID)
	case store.ChangeRefused:
		_, err = tx.Exec(ctx, `INSERT INTO session_index (kind, actor, target, protocol, started_at, ended_at, outcome, first_event_id, last_event_id)
			VALUES ('person', $1, $2, $3, $4, $4, 'refused', $5, $5)`, c.Actor, c.Target, c.Protocol, c.At, c.EventID)
	case store.ChangeClose:
		_, err = tx.Exec(ctx, `UPDATE session_index SET ended_at = $3, outcome = 'ended', last_event_id = $4
			WHERE id = (SELECT id FROM session_index WHERE kind = 'person' AND outcome = 'open' AND actor = $1 AND lower(target) = lower($2)
			            ORDER BY id DESC LIMIT 1)`, c.Actor, c.Target, c.At, c.EventID)
	case store.ChangeRecord:
		_, err = tx.Exec(ctx, `UPDATE session_index SET recorded = true, last_event_id = $3
			WHERE id = (SELECT id FROM session_index WHERE kind = 'person' AND outcome <> 'refused' AND actor = $1 AND lower(target) = lower($2)
			            ORDER BY id DESC LIMIT 1)`, c.Actor, c.Target, c.EventID)
	case store.ChangeCall:
		var r store.SessionRecord
		qerr := tx.QueryRow(ctx, `SELECT id, calls, outcome, started_at FROM session_index WHERE kind = 'agent' AND actor = $1 AND run = $2
			ORDER BY id DESC LIMIT 1 FOR UPDATE`, c.Actor, c.Run).Scan(&r.ID, &r.Calls, &r.Outcome, &r.StartedAt)
		switch {
		case errors.Is(qerr, pgx.ErrNoRows):
			r = store.SessionRecord{StartedAt: c.At}
			store.ApplyCall(&r, c)
			_, err = tx.Exec(ctx, `INSERT INTO session_index (kind, actor, protocol, run, started_at, ended_at, outcome, calls, first_event_id, last_event_id)
				VALUES ('agent', $1, $2, $3, $4, $5, $6, $7, $8, $8)`, c.Actor, c.Protocol, c.Run, c.At, r.EndedAt, r.Outcome, r.Calls, c.EventID)
		case qerr != nil:
			err = qerr
		default:
			store.ApplyCall(&r, c)
			_, err = tx.Exec(ctx, `UPDATE session_index SET calls = $2, outcome = $3, ended_at = $4, last_event_id = $5 WHERE id = $1`,
				r.ID, r.Calls, r.Outcome, r.EndedAt, c.EventID)
		}
	}
	if err != nil {
		return fmt.Errorf("session index: %w", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO session_index_state (one, through) VALUES (true, $1)
		ON CONFLICT (one) DO UPDATE SET through = GREATEST(session_index_state.through, EXCLUDED.through)`, ev.ID)
	return err
}

// catchUpIndex applies every trail row past the index's high-water mark, in
// pages, each page one transaction under the trail's lock.
func (s *PGStore) catchUpIndex(ctx context.Context) error {
	for {
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditChainLockKey); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		var through int64
		if err := tx.QueryRow(ctx, `INSERT INTO session_index_state (one, through) VALUES (true, 0)
			ON CONFLICT (one) DO UPDATE SET through = session_index_state.through RETURNING through`).Scan(&through); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id, ts, actor, action, detail, session_id FROM audit_events WHERE id > $1 ORDER BY id LIMIT 1000`, through)
		if err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		evs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.AuditEvent, error) {
			var e store.AuditEvent
			err := r.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Detail, &e.SessionID)
			return e, err
		})
		if err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		for _, ev := range evs {
			if err := applyIndex(ctx, tx, ev); err != nil {
				_ = tx.Rollback(ctx)
				return err
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		if len(evs) < 1000 {
			return nil
		}
	}
}

// SearchSessions answers a query of the index, newest first.
func (s *PGStore) SearchSessions(ctx context.Context, q store.SessionQuery) ([]store.SessionRecord, error) {
	where, args := []string{"true"}, []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(args))))
	}
	if q.Kind != "" {
		add("kind = ?", q.Kind)
	}
	if q.Actor != "" {
		add("lower(actor) = lower(?)", q.Actor)
	}
	if q.Target != "" {
		add("lower(target) = lower(?)", q.Target)
	}
	if q.Protocol != "" {
		add("protocol = ?", q.Protocol)
	}
	if q.Outcome != "" {
		add("outcome = ?", q.Outcome)
	}
	if q.Recorded != nil {
		add("recorded = ?", *q.Recorded)
	}
	if q.Before > 0 {
		add("id < ?", q.Before)
	}
	if !q.To.IsZero() {
		add("started_at < ?", q.To)
	}
	if !q.From.IsZero() {
		add("(ended_at IS NULL OR ended_at >= ?)", q.From)
	}
	args = append(args, store.SessionPageLimit(q.Limit))
	rows, err := s.pool.Query(ctx, `SELECT id, kind, actor, target, protocol, run, started_at, ended_at, outcome, recorded, calls, first_event_id, last_event_id
		FROM session_index WHERE `+strings.Join(where, " AND ")+fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.SessionRecord, error) {
		var x store.SessionRecord
		err := r.Scan(&x.ID, &x.Kind, &x.Actor, &x.Target, &x.Protocol, &x.Run, &x.StartedAt, &x.EndedAt, &x.Outcome, &x.Recorded, &x.Calls, &x.FirstEventID, &x.LastEventID)
		return x, err
	})
}

// QueryAudit is ListAudit filtered and paged, newest first.
func (s *PGStore) QueryAudit(ctx context.Context, q store.AuditQuery) ([]store.AuditEvent, error) {
	where, args := []string{"true"}, []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(cond, "?", fmt.Sprintf("$%d", len(args))))
	}
	if q.Actor != "" {
		add("lower(actor) = lower(?)", q.Actor)
	}
	if p, ok := strings.CutSuffix(q.Action, "*"); ok {
		add("starts_with(action, ?)", p)
	} else if q.Action != "" {
		add("action = ?", q.Action)
	}
	if q.BeforeID > 0 {
		add("id < ?", q.BeforeID)
	}
	if !q.Since.IsZero() {
		add("ts >= ?", q.Since)
	}
	if !q.Until.IsZero() {
		add("ts < ?", q.Until)
	}
	args = append(args, store.ClampAuditLimit(q.Limit))
	rows, err := s.pool.Query(ctx, `SELECT `+auditReadCols+` FROM audit_events WHERE `+strings.Join(where, " AND ")+
		fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAuditEvent)
}
