package pgstore

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- reviews (Phase 25) ---

// PutCertification is an upsert on (kind, subject_id): a second decision on
// the same finding replaces the first, so the latest human word holds.
func (s *Store) PutCertification(ctx context.Context, c *store.Certification) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO reviews (kind, subject_id, certified_by, certified_at, until, note) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (kind, subject_id) DO UPDATE SET certified_by = EXCLUDED.certified_by, certified_at = EXCLUDED.certified_at, until = EXCLUDED.until, note = EXCLUDED.note`,
		c.Kind, c.SubjectID, c.By, c.At.UTC(), c.Until.UTC(), c.Note)
	return mapErr(err)
}

func (s *Store) ListCertifications(ctx context.Context, now time.Time) ([]store.Certification, error) {
	rows, err := s.pool.Query(ctx, `SELECT kind, subject_id, certified_by, certified_at, until, note FROM reviews WHERE until > $1 ORDER BY kind, subject_id`, now.UTC())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.Certification, error) {
		var c store.Certification
		err := r.Scan(&c.Kind, &c.SubjectID, &c.By, &c.At, &c.Until, &c.Note)
		return c, err
	})
}
