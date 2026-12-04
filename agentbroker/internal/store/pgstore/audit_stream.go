package pgstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// auditSettle is store.AuditSettle; a variable so the live test can shorten
// the wait on a gap that will never fill.
var auditSettle = store.AuditSettle

// ListAuditAfter reads the trail forward (Phase 39). audit_events ids come from
// one sequence, drawn when an INSERT runs and visible only once it commits, so
// a reader can see id n+1 while n is still committing. The rows are walked in
// id order and the walk stops at the first gap whose next row is younger than
// the settle window: the cursor never passes an id that may still turn into a
// row. A gap older than that is an id no row will use (a failed or rolled-back
// insert) and is passed. Ages are measured on the database's clock against the
// row's own ts, so no replica's clock is involved.
func (s *Store) ListAuditAfter(ctx context.Context, after int64, limit int) ([]store.AuditEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, ts, actor, action, detail, clock_timestamp() FROM audit_events WHERE id > $1 ORDER BY id LIMIT $2`, after, store.ClampAuditLimit(limit))
	if err != nil {
		return nil, err
	}
	type aged struct {
		store.AuditEvent
		now time.Time
	}
	got, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (aged, error) {
		var a aged
		err := r.Scan(&a.ID, &a.TS, &a.Actor, &a.Action, &a.Detail, &a.now)
		return a, err
	})
	if err != nil {
		return nil, err
	}
	out := make([]store.AuditEvent, 0, len(got))
	next := after + 1
	for _, a := range got {
		if a.ID != next && a.now.Sub(a.TS) < auditSettle {
			break
		}
		out = append(out, a.AuditEvent)
		next = a.ID + 1
	}
	return out, nil
}

func (s *Store) AuditBacklog(ctx context.Context, after int64, max int) (int, int64, error) {
	var rows int
	var head int64
	if max < 0 {
		max = 0
	}
	err := s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM (SELECT 1 FROM audit_events WHERE id > $1 LIMIT $2) b), coalesce((SELECT max(id) FROM audit_events), 0)`, after, max).Scan(&rows, &head)
	return rows, head, err
}
