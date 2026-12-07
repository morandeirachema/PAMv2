package pgstore

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- user subjects (Phase 50) ---

const userSubjectCols = "id, user_id, issuer, subject, created_by, created_at, proven_at"

// BindUserSubject relies on the table: the foreign key answers for a user
// that does not exist, the unique pair for a subject already bound.
func (s *Store) BindUserSubject(ctx context.Context, b *store.UserSubject) error {
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO user_subjects (user_id, issuer, subject, created_by) VALUES ($1,$2,$3,$4) RETURNING id, created_at`,
		b.UserID, b.Issuer, b.Subject, b.CreatedBy).Scan(&b.ID, &b.CreatedAt))
}

func (s *Store) UnbindUserSubject(ctx context.Context, userID, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM user_subjects WHERE id = $1 AND user_id = $2`, id, userID))
}

func (s *Store) UserBySubject(ctx context.Context, issuer, subject string) (*store.User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT u.id, u.username, u.role, u.groups, u.token_hash, u.created_at, u.token_expires_at
		FROM user_subjects b JOIN public.users u ON u.id = b.user_id WHERE b.issuer = $1 AND b.subject = $2`, issuer, subject))
}

// SignedInAs reads the server's record of single sign-on subjects (PAMv2's
// Phase 4): the name it pinned to (issuer, subject), the most recently seen
// when a renamed account holds more than one.
func (s *Store) SignedInAs(ctx context.Context, issuer, subject string) (string, error) {
	var name string
	err := s.pool.QueryRow(ctx, `SELECT username FROM public.sso_subjects WHERE issuer = $1 AND subject = $2
		ORDER BY last_seen DESC, id DESC LIMIT 1`, issuer, subject).Scan(&name)
	return name, mapErr(err)
}

func (s *Store) ListUserSubjects(ctx context.Context) ([]store.UserSubject, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+userSubjectCols+` FROM user_subjects ORDER BY id`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.UserSubject, error) { return scanSubject(r) })
	if out == nil {
		out = []store.UserSubject{}
	}
	return out, err
}

func scanSubject(r pgx.Row) (store.UserSubject, error) {
	var b store.UserSubject
	err := r.Scan(&b.ID, &b.UserID, &b.Issuer, &b.Subject, &b.CreatedBy, &b.CreatedAt, &b.ProvenAt)
	return b, err
}

// --- proofs (Phase 52) ---

// ProveUserSubject runs in one transaction that locks the pair's row, so two
// proofs of one subject, or a proof and a binding, cannot both stand: the
// unique pair answers whichever inserts second.
func (s *Store) ProveUserSubject(ctx context.Context, userID int64, issuer, subject, by string, at time.Time) (store.Proof, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return store.Proof{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	at = at.UTC()
	var p store.Proof
	cur, err := scanSubject(tx.QueryRow(ctx, `SELECT `+userSubjectCols+` FROM user_subjects WHERE issuer = $1 AND subject = $2 FOR UPDATE`, issuer, subject))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		p.Outcome = store.ProofCreated
	case err != nil:
		return store.Proof{}, err
	case cur.UserID == userID:
		prev := cur
		p.Prev, p.Outcome = &prev, store.ProofUpgraded
		if cur.ProvenAt != nil {
			p.Outcome = store.ProofAgain
		}
		p.Binding, err = scanSubject(tx.QueryRow(ctx, `UPDATE user_subjects SET proven_at = $2 WHERE id = $1 RETURNING `+userSubjectCols, cur.ID, at))
		if err != nil {
			return store.Proof{}, mapErr(err)
		}
		return p, mapErr(tx.Commit(ctx))
	case cur.ProvenAt != nil:
		return store.Proof{}, store.ErrConflict
	default:
		prev := cur
		p.Prev, p.Outcome = &prev, store.ProofReplaced
		if _, err := tx.Exec(ctx, `DELETE FROM user_subjects WHERE id = $1`, cur.ID); err != nil {
			return store.Proof{}, err
		}
	}
	p.Binding, err = scanSubject(tx.QueryRow(ctx, `INSERT INTO user_subjects (user_id, issuer, subject, created_by, created_at, proven_at) VALUES ($1,$2,$3,$4,$5,$5) RETURNING `+userSubjectCols,
		userID, issuer, subject, by, at))
	if err != nil {
		return store.Proof{}, mapErr(err)
	}
	return p, mapErr(tx.Commit(ctx))
}

// RestoreUserSubject deletes the proof's binding and puts back the one that
// stood before under its own id, in one transaction.
func (s *Store) RestoreUserSubject(ctx context.Context, p store.Proof) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := affected(tx.Exec(ctx, `DELETE FROM user_subjects WHERE id = $1 AND user_id = $2`, p.Binding.ID, p.Binding.UserID)); err != nil {
		return err
	}
	if b := p.Prev; b != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO user_subjects (id, user_id, issuer, subject, created_by, created_at, proven_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			b.ID, b.UserID, b.Issuer, b.Subject, b.CreatedBy, b.CreatedAt, b.ProvenAt); err != nil {
			return mapErr(err)
		}
	}
	return mapErr(tx.Commit(ctx))
}

func (s *Store) ProvenAt(ctx context.Context, username, issuer string) (time.Time, error) {
	var at *time.Time
	// A proof here, or a sign-in to the server through that provider, which
	// verified the same kind of ID token (PAMv2's Phase 4): the latest of
	// either.
	err := s.pool.QueryRow(ctx, `SELECT max(t) FROM (
		SELECT b.proven_at AS t FROM user_subjects b JOIN public.users u ON u.id = b.user_id
		 WHERE u.username = $1 AND b.issuer = $2 AND b.proven_at IS NOT NULL
		UNION ALL
		SELECT s.last_seen FROM public.sso_subjects s WHERE lower(s.username) = lower($1) AND s.issuer = $2
	) proofs`, username, issuer).Scan(&at)
	if err != nil {
		return time.Time{}, err
	}
	if at == nil {
		return time.Time{}, store.ErrNotFound
	}
	return at.UTC(), nil
}

// --- sign-in states (Phase 52) ---

const signinCols = "state_hash, browser_hash, user_id, issuer, expires_at, used_at, created_at, iss_required"

func (s *Store) CreateSignInState(ctx context.Context, st *store.SignInState) error {
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO signin_states (state_hash, browser_hash, user_id, issuer, expires_at, iss_required) VALUES ($1,$2,$3,$4,$5,$6) RETURNING created_at`,
		st.StateHash, st.BrowserHash, st.UserID, st.Issuer, st.ExpiresAt.UTC(), st.IssRequired).Scan(&st.CreatedAt))
}

func (s *Store) ConsumeSignInState(ctx context.Context, stateHash string, now time.Time) (*store.SignInState, error) {
	var st store.SignInState
	err := s.pool.QueryRow(ctx, `UPDATE signin_states SET used_at = $2 WHERE state_hash = $1 AND expires_at > $2 AND used_at IS NULL RETURNING `+signinCols,
		stateHash, now.UTC()).Scan(&st.StateHash, &st.BrowserHash, &st.UserID, &st.Issuer, &st.ExpiresAt, &st.UsedAt, &st.CreatedAt, &st.IssRequired)
	if err != nil {
		return nil, mapErr(err)
	}
	return &st, nil
}

func (s *Store) SweepSignInStates(ctx context.Context, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM signin_states WHERE expires_at <= $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}
