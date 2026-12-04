package pgstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- delegations (Phase 31) ---

const delegationCols = "id, token_hash, parent, parent_delegation, child, tools, actor_chain, root_owner, call_id, expires_at, revoked_at, revoked_by, created_at, for_user, for_user_issuer, actors"

func scanDelegation(r pgx.Row) (store.Delegation, error) {
	var d store.Delegation
	err := r.Scan(&d.ID, &d.TokenHash, &d.Parent, &d.ParentDelegation, &d.Child, &d.Tools, &d.ActorChain, &d.RootOwner, &d.CallID, &d.ExpiresAt, &d.RevokedAt, &d.RevokedBy, &d.CreatedAt, &d.SessionUser, &d.SessionUserIssuer, &d.Actors)
	if d.Tools == nil {
		d.Tools = []string{}
	}
	return d, err
}

func (s *Store) CreateDelegation(ctx context.Context, d *store.Delegation) error {
	tools := d.Tools
	if tools == nil {
		tools = []string{}
	}
	err := s.pool.QueryRow(ctx, `INSERT INTO delegations (token_hash, parent, parent_delegation, child, tools, actor_chain, root_owner, call_id, expires_at, for_user, for_user_issuer, actors)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id, created_at`,
		d.TokenHash, d.Parent, d.ParentDelegation, d.Child, tools, d.ActorChain, d.RootOwner, d.CallID, d.ExpiresAt.UTC(), d.SessionUser, d.SessionUserIssuer, d.Actors).Scan(&d.ID, &d.CreatedAt)
	return mapErr(err)
}

func (s *Store) GetDelegation(ctx context.Context, id int64) (*store.Delegation, error) {
	d, err := scanDelegation(s.pool.QueryRow(ctx, `SELECT `+delegationCols+` FROM delegations WHERE id = $1`, id))
	if err != nil {
		return nil, mapErr(err)
	}
	return &d, nil
}

func (s *Store) GetDelegationByTokenHash(ctx context.Context, hash string) (*store.Delegation, error) {
	if hash == "" {
		return nil, store.ErrNotFound
	}
	d, err := scanDelegation(s.pool.QueryRow(ctx, `SELECT `+delegationCols+` FROM delegations WHERE token_hash = $1`, hash))
	if err != nil {
		return nil, mapErr(err)
	}
	return &d, nil
}

func (s *Store) ListDelegations(ctx context.Context) ([]store.Delegation, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+delegationCols+` FROM delegations ORDER BY id`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.Delegation, error) { return scanDelegation(r) })
	if out == nil {
		out = []store.Delegation{}
	}
	return out, err
}

// RevokeDelegation is one conditional statement: the first revocation wins and
// a second answers ErrConflict, told apart from an unknown id by a lookup.
func (s *Store) RevokeDelegation(ctx context.Context, id int64, by string, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE delegations SET revoked_at = $2, revoked_by = $3 WHERE id = $1 AND revoked_at IS NULL`, id, at.UTC(), by)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	if _, err := s.GetDelegation(ctx, id); err != nil {
		return err
	}
	return store.ErrConflict
}

// SweepExpiredDelegations deletes in one statement and returns what went, so
// two replicas sweeping at once never both claim a row.
func (s *Store) SweepExpiredDelegations(ctx context.Context, now time.Time) ([]store.Delegation, error) {
	rows, err := s.pool.Query(ctx, `DELETE FROM delegations WHERE expires_at <= $1 RETURNING `+delegationCols, now.UTC())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.Delegation, error) { return scanDelegation(r) })
}
