package pgstore

import (
	"context"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- stopped runs and shared signals (Phase 57) ---

func (s *Store) StopRun(ctx context.Context, r *store.StoppedRun) error {
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO stopped_runs (run_id, stopped_by, reason) VALUES ($1,$2,$3) RETURNING stopped_at`,
		r.RunID, r.StoppedBy, r.Reason).Scan(&r.StoppedAt))
}

func (s *Store) GetStoppedRun(ctx context.Context, runID string) (*store.StoppedRun, error) {
	var r store.StoppedRun
	if err := s.pool.QueryRow(ctx, `SELECT run_id, stopped_by, reason, stopped_at FROM stopped_runs WHERE run_id = $1`, runID).
		Scan(&r.RunID, &r.StoppedBy, &r.Reason, &r.StoppedAt); err != nil {
		return nil, mapErr(err)
	}
	return &r, nil
}

// SpendSET is one insert: the jti's key decides between racing replicas.
func (s *Store) ListStoppedRuns(ctx context.Context) ([]store.StoppedRun, error) {
	rows, err := s.pool.Query(ctx, `SELECT run_id, stopped_by, reason, stopped_at FROM stopped_runs ORDER BY stopped_at DESC, run_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.StoppedRun
	for rows.Next() {
		var r store.StoppedRun
		if err := rows.Scan(&r.RunID, &r.StoppedBy, &r.Reason, &r.StoppedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UnstopRun(ctx context.Context, runID string) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM stopped_runs WHERE run_id = $1`, runID))
}

func (s *Store) SpendSET(ctx context.Context, issuer, jti string, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `INSERT INTO spent_sets (issuer, jti, seen_at) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, issuer, jti, at.UTC())
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrConflict
	}
	return nil
}

func (s *Store) ForgetSET(ctx context.Context, issuer, jti string) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM spent_sets WHERE issuer = $1 AND jti = $2`, issuer, jti))
}

func (s *Store) SweepSpentSETs(ctx context.Context, before time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM spent_sets WHERE seen_at < $1`, before.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// RevokeSubjectBefore keeps the later of two revocations.
func (s *Store) RevokeSubjectBefore(ctx context.Context, issuer, subject string, at time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO subject_signals (issuer, subject, not_before) VALUES ($1,$2,$3)
ON CONFLICT (issuer, subject) DO UPDATE SET not_before = GREATEST(COALESCE(subject_signals.not_before, EXCLUDED.not_before), EXCLUDED.not_before), updated_at = now()`,
		issuer, subject, at.UTC())
	return mapErr(err)
}

func (s *Store) SetSubjectDisabled(ctx context.Context, issuer, subject string, disabled bool) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO subject_signals (issuer, subject, disabled) VALUES ($1,$2,$3)
ON CONFLICT (issuer, subject) DO UPDATE SET disabled = EXCLUDED.disabled, updated_at = now()`, issuer, subject, disabled)
	return mapErr(err)
}

func (s *Store) PurgeSubject(ctx context.Context, issuer, subject string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO subject_signals (issuer, subject, purged) VALUES ($1,$2,TRUE)
ON CONFLICT (issuer, subject) DO UPDATE SET purged = TRUE, updated_at = now()`, issuer, subject)
	return mapErr(err)
}

func (s *Store) GetSubjectSignal(ctx context.Context, issuer, subject string) (*store.SubjectSignal, error) {
	var g store.SubjectSignal
	if err := s.pool.QueryRow(ctx, `SELECT issuer, subject, not_before, disabled, purged, updated_at FROM subject_signals WHERE issuer = $1 AND subject = $2`, issuer, subject).
		Scan(&g.Issuer, &g.Subject, &g.NotBefore, &g.Disabled, &g.Purged, &g.UpdatedAt); err != nil {
		return nil, mapErr(err)
	}
	return &g, nil
}
