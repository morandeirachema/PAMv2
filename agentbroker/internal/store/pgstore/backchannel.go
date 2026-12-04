package pgstore

import (
	"context"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- questions put to approvers' authenticators (Phase 67) ---

const backchannelCols = `id, call_id, approver, issuer, subject, auth_req_enc, asking, interval_secs, next_at, asked_at, expires_at, created_at`

func scanBackchannel(row pgx.Row) (*store.BackchannelRequest, error) {
	var r store.BackchannelRequest
	if err := row.Scan(&r.ID, &r.CallID, &r.Approver, &r.Issuer, &r.Subject, &r.AuthReqEnc, &r.Asking, &r.Interval, &r.NextAt, &r.AskedAt, &r.ExpiresAt, &r.CreatedAt); err != nil {
		return nil, mapErr(err)
	}
	return &r, nil
}

func collectBackchannel(rows pgx.Rows, err error) ([]store.BackchannelRequest, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.BackchannelRequest{}
	for rows.Next() {
		r, err := scanBackchannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *Store) CreateBackchannelRequest(ctx context.Context, r *store.BackchannelRequest) error {
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO backchannel_requests (call_id, approver, issuer, subject, auth_req_enc, asking, interval_secs, next_at, asked_at, expires_at)
		VALUES ($1,$2,$3,$4,$5,false,$6,$7,$8,$9) RETURNING id, created_at`,
		r.CallID, r.Approver, r.Issuer, r.Subject, r.AuthReqEnc, r.Interval, r.NextAt.UTC(), r.AskedAt, r.ExpiresAt.UTC()).Scan(&r.ID, &r.CreatedAt))
}

// ClaimBackchannelRequests is one UPDATE over rows it locks and skips the
// locked: a row due on two replicas at once goes to one of them.
func (s *Store) ClaimBackchannelRequests(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]store.BackchannelRequest, error) {
	return collectBackchannel(s.pool.Query(ctx, `UPDATE backchannel_requests SET next_at = $2 WHERE id IN (
			SELECT id FROM backchannel_requests WHERE next_at <= $1 AND expires_at > $1
			ORDER BY next_at, id LIMIT $3 FOR UPDATE SKIP LOCKED)
		RETURNING `+backchannelCols, now.UTC(), now.Add(lease).UTC(), limit))
}

// BeginBackchannelAsk leans on the partial unique index over asking rows: of
// two replicas marking two requests of one approver, one gets the violation.
func (s *Store) BeginBackchannelAsk(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, `UPDATE backchannel_requests SET asking = true WHERE id = $1`, id)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) SaveBackchannelRequest(ctx context.Context, r *store.BackchannelRequest) error {
	tag, err := s.pool.Exec(ctx, `UPDATE backchannel_requests SET auth_req_enc = $2, interval_secs = $3, next_at = $4, asked_at = $5, expires_at = $6 WHERE id = $1`,
		r.ID, r.AuthReqEnc, r.Interval, r.NextAt.UTC(), r.AskedAt, r.ExpiresAt.UTC())
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// TakeBackchannelRequest is one DELETE: exactly one caller sees the row.
func (s *Store) TakeBackchannelRequest(ctx context.Context, id int64) (*store.BackchannelRequest, error) {
	return scanBackchannel(s.pool.QueryRow(ctx, `DELETE FROM backchannel_requests WHERE id = $1 RETURNING `+backchannelCols, id))
}

func (s *Store) DeleteBackchannelRequests(ctx context.Context, callID string) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM backchannel_requests WHERE call_id = $1`, callID)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

func (s *Store) ListBackchannelRequests(ctx context.Context) ([]store.BackchannelRequest, error) {
	return collectBackchannel(s.pool.Query(ctx, `SELECT `+backchannelCols+` FROM backchannel_requests ORDER BY id`))
}

func (s *Store) SweepBackchannelRequests(ctx context.Context, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM backchannel_requests WHERE expires_at <= $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}
