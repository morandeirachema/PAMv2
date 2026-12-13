package pgstore

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/morandeirachema/pamv2/internal/store"
)

// The agent broker's inventory methods (store.AgentInventoryStore, PAMv2's
// Phase 5): each is one statement, conditional where two replicas could race.

// GetTargetByName returns the target of exactly that name.
func (s *PGStore) GetTargetByName(ctx context.Context, name string) (*store.Target, error) {
	return getOne(ctx, s.pool, scanTarget, `SELECT `+targetCols+` FROM targets WHERE name = $1`, name)
}

// DisableTarget marks the target stopped, only while it is not.
func (s *PGStore) DisableTarget(ctx context.Context, id int64, at time.Time, by, reason string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE targets SET disabled_at = $2, disabled_by = $3, disabled_reason = $4 WHERE id = $1 AND disabled_at IS NULL`,
		id, at.UTC(), by, reason)
	return s.conditional(ctx, `SELECT 1 FROM targets WHERE id = $1`, id, tag, err)
}

// EnableTarget clears the stop, only on a stopped target.
func (s *PGStore) EnableTarget(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, `UPDATE targets SET disabled_at = NULL, disabled_by = '', disabled_reason = '' WHERE id = $1 AND disabled_at IS NOT NULL`, id)
	return s.conditional(ctx, `SELECT 1 FROM targets WHERE id = $1`, id, tag, err)
}

// ReserveCredentialID takes the next value of the credentials' sequence.
func (s *PGStore) ReserveCredentialID(ctx context.Context) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT nextval(pg_get_serial_sequence('credentials', 'id'))`).Scan(&id)
	return id, err
}

// SwapCredentialSecret is one conditional UPDATE on the envelope the caller opened.
func (s *PGStore) SwapCredentialSecret(ctx context.Context, id int64, oldEnc, newEnc string, at time.Time) error {
	// An attachment swaps its account's envelope, once for every target that
	// holds it (PAMv2's Phase 18).
	if acct, err := s.sharedAccountOf(ctx, id); err != nil {
		return err
	} else if acct != nil {
		tag, err := s.pool.Exec(ctx, `UPDATE shared_accounts SET secret_enc = $3, rotated_at = $4 WHERE id = $1 AND secret_enc = $2`,
			*acct, oldEnc, newEnc, at.UTC())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return store.ErrConflict
		}
		return nil
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE credentials SET secret_enc = $3, rotated_at = $4, double_lock_holder = '', double_lock_verifier = '', double_lock_enc = ''
		  WHERE id = $1 AND secret_enc = $2`, id, oldEnc, newEnc, at.UTC())
	return s.conditional(ctx, `SELECT 1 FROM credentials WHERE id = $1`, id, tag, err)
}

// ConnectCredential is one conditional UPDATE on an unconnected credential's envelope.
func (s *PGStore) ConnectCredential(ctx context.Context, id int64, oldEnc, newEnc, scope string, at time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE credentials SET secret_enc = $3, scope = $4, connected_at = $5 WHERE id = $1 AND secret_enc = $2 AND connected_at IS NULL`,
		id, oldEnc, newEnc, scope, at.UTC())
	return s.conditional(ctx, `SELECT 1 FROM credentials WHERE id = $1`, id, tag, err)
}

// SetScopeChallenge is one UPDATE, held to oauth_login credentials.
func (s *PGStore) SetScopeChallenge(ctx context.Context, id int64, scope string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE credentials SET scope_challenge = $2 WHERE id = $1 AND secret_type = 'oauth_login'`, id, scope)
}

// TouchTargetGrant stamps last_used_at.
func (s *PGStore) TouchTargetGrant(ctx context.Context, id int64, at time.Time) error {
	return execExpectingRow(ctx, s.pool, `UPDATE target_grants SET last_used_at = $2 WHERE id = $1`, id, at.UTC())
}

// DeleteAgentGrants is one DELETE of the agent's grants, on one target or all.
func (s *PGStore) DeleteAgentGrants(ctx context.Context, targetID int64, agent string) (int, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM target_grants WHERE subject_type = $1 AND subject = $2 AND ($3::bigint = 0 OR target_id = $3::bigint)`,
		store.GrantSubjectAgent, agent, targetID)
	if err != nil {
		return 0, err
	}
	n := int(tag.RowsAffected())
	if n == 0 && targetID > 0 {
		return 0, store.ErrNotFound
	}
	return n, nil
}

// conditional reads a conditional UPDATE: one row changed is done; none is
// ErrNotFound when exists finds no row, else ErrConflict (the row was not in
// the state the statement asked for).
func (s *PGStore) conditional(ctx context.Context, exists string, id int64, tag pgconn.CommandTag, err error) error {
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var one int
	if err := s.pool.QueryRow(ctx, exists, id).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		return err
	}
	return store.ErrConflict
}

// nonNilStrings is s, or an empty list for nil: the text[] columns are NOT NULL.
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ListAgentGrants reads the agents' grants, of one target or of all.
func (s *PGStore) ListAgentGrants(ctx context.Context, targetID int64) ([]store.TargetGrant, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, target_id, subject_type, subject, created_by, expires_at, time_frame, credential_id, rights,
		        justification, namespaces, last_used_at, created_at
		   FROM target_grants WHERE subject_type = $1 AND ($2::bigint = 0 OR target_id = $2::bigint) ORDER BY id`,
		store.GrantSubjectAgent, targetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.TargetGrant, error) {
		var g store.TargetGrant
		err := row.Scan(&g.ID, &g.TargetID, &g.SubjectType, &g.Subject, &g.CreatedBy, &g.ExpiresAt, &g.TimeFrame, &g.CredentialID, &g.Rights,
			&g.Justification, &g.Namespaces, &g.LastUsedAt, &g.CreatedAt)
		if len(g.Namespaces) == 0 {
			g.Namespaces = nil
		}
		return g, err
	})
}

// DeleteAgentGrant is one DELETE held to agents' grants.
func (s *PGStore) DeleteAgentGrant(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM target_grants WHERE id = $1 AND subject_type = $2`, id, store.GrantSubjectAgent)
}
