package pgstore

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/store"
)

// store.TrailReadStore over the one trail (PAMv2's Phase 6): the agent
// broker's chain reads, from its own store, on the rows of chain 2.

func (s *PGStore) queryTrail(ctx context.Context, where string, order string, limit int, args ...any) ([]auditchain.Event, error) {
	q := `SELECT ` + trailCols + ` FROM audit_events WHERE chain = 2`
	if where != "" {
		q += ` AND ` + where
	}
	q += ` ORDER BY id ` + order
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(` LIMIT $%d`, len(args))
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, scanTrail)
	if out == nil {
		out = []auditchain.Event{}
	}
	return out, err
}

// ListChain returns the trail's rows oldest first.
func (s *PGStore) ListChain(ctx context.Context, limit int) ([]auditchain.Event, error) {
	return s.queryTrail(ctx, "", "ASC", limit)
}

// ListChainBySession returns one run's rows.
func (s *PGStore) ListChainBySession(ctx context.Context, sessionID string) ([]auditchain.Event, error) {
	if sessionID == "" {
		return []auditchain.Event{}, nil
	}
	return s.queryTrail(ctx, "session_id = $1", "ASC", 0, sessionID)
}

// FindChain returns the rows q finds, newest first.
func (s *PGStore) FindChain(ctx context.Context, q store.ChainQuery) ([]auditchain.Event, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultChainQueryLimit
	}
	where, args := `action = $1 AND ts >= $2`, []any{q.Action, q.Since.UTC()}
	add := func(clause string, v any) {
		args = append(args, v)
		where += fmt.Sprintf(clause, len(args))
	}
	if q.Actor != "" {
		add(` AND actor = $%d`, q.Actor)
	}
	if q.SessionID != "" {
		add(` AND session_id = $%d`, q.SessionID)
	}
	if !q.Before.IsZero() {
		add(` AND ts < $%d`, q.Before.UTC())
	}
	for _, part := range q.Contains {
		add(` AND strpos(detail, $%d) > 0`, part)
	}
	return s.queryTrail(ctx, where, "DESC", limit, args...)
}

// CountChainActions counts an actor's trail rows of the actions since a time.
func (s *PGStore) CountChainActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE chain = 2 AND actor = $1 AND action = ANY($2) AND ts >= $3`,
		actor, actions, since.UTC()).Scan(&n)
	return n, err
}

// ListRuns aggregates the trail's runs, latest first.
func (s *PGStore) ListRuns(ctx context.Context, limit int) ([]store.RunSummary, error) {
	q := `
		SELECT session_id, min(actor), min(on_behalf_of), max(client), min(ts), max(ts), count(*),
		       count(*) FILTER (WHERE action = $1),
		       count(*) FILTER (WHERE action = $2 OR action = $3),
		       GREATEST(count(*) FILTER (WHERE action = $4) - count(*) FILTER (WHERE action = ANY($5)), 0)
		FROM audit_events WHERE chain = 2 AND session_id <> ''
		GROUP BY session_id ORDER BY max(ts) DESC, session_id`
	args := []any{store.RunActionExecuted, store.RunActionDenied, store.RunActionApprovalDenied, store.RunActionPending, store.RunDecidedActions}
	if limit > 0 {
		args = append(args, limit)
		q += ` LIMIT $6`
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.RunSummary, error) {
		var x store.RunSummary
		err := r.Scan(&x.SessionID, &x.Agent, &x.Owner, &x.Client, &x.FirstAt, &x.LastAt, &x.Events, &x.Executed, &x.Denied, &x.Pending)
		return x, err
	})
	if out == nil {
		out = []store.RunSummary{}
	}
	return out, err
}

// CountAuditActions counts an actor's audit rows of the actions since a time.
func (s *PGStore) CountAuditActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE actor = $1 AND action = ANY($2) AND ts >= $3`,
		actor, actions, since.UTC()).Scan(&n)
	return n, err
}

// AuditBacklog counts the rows after an id, up to max, and reads the highest id.
func (s *PGStore) AuditBacklog(ctx context.Context, after int64, max int) (int, int64, error) {
	if max < 0 {
		max = 0
	}
	var rows int
	var head int64
	err := s.pool.QueryRow(ctx,
		`SELECT (SELECT count(*) FROM (SELECT 1 FROM audit_events WHERE id > $1 LIMIT $2) b), coalesce((SELECT max(id) FROM audit_events), 0)`,
		after, max).Scan(&rows, &head)
	return rows, head, err
}

// ListChainBetween returns the trail's rows stamped in [since, until) after
// an id, oldest first.
func (s *PGStore) ListChainBetween(ctx context.Context, since, until time.Time, afterID int64, limit int) ([]auditchain.Event, error) {
	return s.queryTrail(ctx, "ts >= $1 AND ts < $2 AND id > $3", "ASC", limit, since.UTC(), until.UTC(), afterID)
}

// ReserveAuditIDs lifts the audit rows' sequence above an id under the trail's
// lock, which every row is written under once the trail is set; a sequence
// already past it is left alone, so ids never go back.
func (s *PGStore) ReserveAuditIDs(ctx context.Context, above int64) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditChainLockKey); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		SELECT setval(q.seq, $1)
		FROM (SELECT pg_get_serial_sequence('audit_events', 'id')::regclass AS seq) q
		WHERE coalesce(pg_sequence_last_value(q.seq), 0) < $1`, above); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
