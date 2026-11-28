package pgstore

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamvmcp/internal/store"
)

// --- user subjects (Phase 50) ---

const userSubjectCols = "id, user_id, issuer, subject, created_by, created_at"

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
	return scanUser(s.pool.QueryRow(ctx, `SELECT u.id, u.username, u.role, u.groups, u.token_hash, u.created_at
		FROM user_subjects b JOIN users u ON u.id = b.user_id WHERE b.issuer = $1 AND b.subject = $2`, issuer, subject))
}

func (s *Store) ListUserSubjects(ctx context.Context) ([]store.UserSubject, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+userSubjectCols+` FROM user_subjects ORDER BY id`)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.UserSubject, error) {
		var b store.UserSubject
		err := r.Scan(&b.ID, &b.UserID, &b.Issuer, &b.Subject, &b.CreatedBy, &b.CreatedAt)
		return b, err
	})
	if out == nil {
		out = []store.UserSubject{}
	}
	return out, err
}
