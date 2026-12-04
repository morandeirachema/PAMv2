package pgstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- pending OAuth logins (Phase 48) ---

const loginCols = "state_hash, credential_id, started_by, expires_at, used_at, created_at, browser_hash, iss_required"

func scanLogin(r pgx.Row) (store.OAuthLogin, error) {
	var l store.OAuthLogin
	err := r.Scan(&l.StateHash, &l.CredentialID, &l.StartedBy, &l.ExpiresAt, &l.UsedAt, &l.CreatedAt, &l.BrowserHash, &l.IssRequired)
	return l, err
}

// CreateOAuthLogin: a credential that does not exist is the foreign key's
// refusal, read as ErrNotFound like every other missing parent.
func (s *Store) CreateOAuthLogin(ctx context.Context, l *store.OAuthLogin) error {
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO oauth_logins (state_hash, credential_id, started_by, expires_at, browser_hash, iss_required) VALUES ($1,$2,$3,$4,$5,$6) RETURNING created_at`,
		l.StateHash, l.CredentialID, l.StartedBy, l.ExpiresAt.UTC(), l.BrowserHash, l.IssRequired).Scan(&l.CreatedAt))
}

// ConsumeOAuthLogin is one conditional UPDATE: exactly one caller, on any
// replica, sees the row come back.
func (s *Store) ConsumeOAuthLogin(ctx context.Context, stateHash string, now time.Time) (*store.OAuthLogin, error) {
	l, err := scanLogin(s.pool.QueryRow(ctx, `UPDATE oauth_logins SET used_at = $2 WHERE state_hash = $1 AND expires_at > $2 AND used_at IS NULL
		RETURNING `+loginCols, stateHash, now.UTC()))
	if err != nil {
		return nil, mapErr(err)
	}
	return &l, nil
}

// ConnectCredential is one conditional UPDATE on the envelope the caller
// read: a credential that was connected, replaced or re-sealed meanwhile is
// left as it is.
func (s *Store) ConnectCredential(ctx context.Context, id int64, oldEnc, newEnc, scope string, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE credentials SET secret_enc = $3, scope = $4, connected_at = $5 WHERE id = $1 AND secret_enc = $2 AND connected_at IS NULL`,
		id, oldEnc, newEnc, scope, at.UTC())
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var one int
	if err := s.pool.QueryRow(ctx, `SELECT 1 FROM credentials WHERE id = $1`, id).Scan(&one); err != nil {
		return mapErr(err) // gone: ErrNotFound
	}
	return store.ErrConflict
}

// SetScopeChallenge is one UPDATE, held to the oauth_login rows.
func (s *Store) SetScopeChallenge(ctx context.Context, id int64, scope string) error {
	return affected(s.pool.Exec(ctx, `UPDATE credentials SET scope_challenge = $2 WHERE id = $1 AND kind = 'oauth_login'`, id, scope))
}

// SweepOAuthLogins is one DELETE: a row is claimed by exactly one sweeper.
func (s *Store) SweepOAuthLogins(ctx context.Context, now time.Time) ([]store.OAuthLogin, error) {
	rows, err := s.pool.Query(ctx, `DELETE FROM oauth_logins WHERE expires_at <= $1 RETURNING `+loginCols, now.UTC())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.OAuthLogin, error) { return scanLogin(r) })
}
