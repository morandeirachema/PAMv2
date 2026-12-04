package pgstore

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// --- plans (Phase 58) ---

func (s *Store) CreatePlan(ctx context.Context, p *store.Plan) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO plans (call_id, agent, subject, run_id, purpose, minutes, token_hash) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING created_at`,
			p.CallID, p.Agent, p.Subject, p.RunID, p.Purpose, p.Minutes, p.TokenHash).Scan(&p.CreatedAt); err != nil {
			return mapErr(err)
		}
		for _, st := range p.Steps {
			approvers := st.Approvers
			if approvers == nil {
				approvers = []string{}
			}
			if _, err := tx.Exec(ctx, `INSERT INTO plan_steps (call_id, idx, tool, args_sha256, args, rule_id, approvers, needs_approval, tool_version) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
				p.CallID, st.Index, st.Tool, st.ArgsHash, []byte(st.Args), st.RuleID, approvers, st.NeedsApproval, st.ToolVersion); err != nil {
				return mapErr(err)
			}
		}
		return nil
	})
}

func (s *Store) GetPlan(ctx context.Context, callID string) (*store.Plan, error) {
	var p store.Plan
	err := s.pool.QueryRow(ctx, `SELECT call_id, agent, subject, run_id, purpose, minutes, approved_by, approved_at, expires_at, token_hash, created_at FROM plans WHERE call_id = $1`, callID).
		Scan(&p.CallID, &p.Agent, &p.Subject, &p.RunID, &p.Purpose, &p.Minutes, &p.ApprovedBy, &p.ApprovedAt, &p.ExpiresAt, &p.TokenHash, &p.CreatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	rows, err := s.pool.Query(ctx, `SELECT idx, tool, args_sha256, args, rule_id, approvers, needs_approval, tool_version, used_at, used_by FROM plan_steps WHERE call_id = $1 ORDER BY idx`, callID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var st store.PlanStep
		var args []byte
		if err := rows.Scan(&st.Index, &st.Tool, &st.ArgsHash, &args, &st.RuleID, &st.Approvers, &st.NeedsApproval, &st.ToolVersion, &st.UsedAt, &st.UsedBy); err != nil {
			return nil, err
		}
		st.Args = args
		p.Steps = append(p.Steps, st)
	}
	return &p, rows.Err()
}

func (s *Store) ActivatePlan(ctx context.Context, callID, approvedBy string, at, expires time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE plans SET approved_by = $2, approved_at = $3, expires_at = $4 WHERE call_id = $1 AND approved_at IS NULL`,
		callID, approvedBy, at.UTC(), expires.UTC())
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var one int
	if err := s.pool.QueryRow(ctx, `SELECT 1 FROM plans WHERE call_id = $1`, callID).Scan(&one); err != nil {
		return mapErr(err)
	}
	return store.ErrConflict
}

// SpendPlanStep is one statement: the candidate is locked (SKIP LOCKED, so a
// racing call takes another step or none) and spent in the same update.
//
// The approver groups are compared as sets, each array containing the other.
func (s *Store) SpendPlanStep(ctx context.Context, m store.StepMatch, callID string, now time.Time) (string, int, error) {
	var plan string
	var idx int
	approvers := m.Approvers
	if approvers == nil {
		approvers = []string{}
	}
	err := s.pool.QueryRow(ctx, `WITH c AS (
    SELECT st.call_id, st.idx FROM plan_steps st JOIN plans p ON p.call_id = st.call_id
    WHERE p.subject = $1 AND p.run_id = $2 AND st.tool = $3 AND st.args_sha256 = $4 AND st.rule_id = $5
      AND st.approvers @> $8::text[] AND st.approvers <@ $8::text[] AND st.tool_version = $9
      AND st.needs_approval AND st.used_at IS NULL AND p.approved_at IS NOT NULL AND p.expires_at > $7
    ORDER BY p.approved_at, st.call_id, st.idx
    LIMIT 1
    FOR UPDATE OF st SKIP LOCKED)
UPDATE plan_steps st SET used_at = $7, used_by = $6 FROM c
WHERE st.call_id = c.call_id AND st.idx = c.idx AND st.used_at IS NULL
RETURNING st.call_id, st.idx`, m.Subject, m.Run, m.Tool, m.ArgsHash, m.RuleID, callID, now.UTC(), approvers, m.ToolVersion).Scan(&plan, &idx)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, store.ErrNotFound
	}
	if err != nil {
		return "", 0, mapErr(err)
	}
	return plan, idx, nil
}

func (s *Store) EndPlan(ctx context.Context, tokenHash, subject string, now time.Time) (*store.Plan, error) {
	var callID string
	err := s.pool.QueryRow(ctx, `UPDATE plans SET expires_at = $3
WHERE token_hash = $1 AND token_hash <> '' AND subject = $2 AND approved_at IS NOT NULL AND expires_at > $3
RETURNING call_id`, tokenHash, subject, now.UTC()).Scan(&callID)
	if err != nil {
		return nil, mapErr(err)
	}
	return s.GetPlan(ctx, callID)
}

func (s *Store) DeletePlan(ctx context.Context, callID string) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM plans WHERE call_id = $1`, callID))
}

func (s *Store) SweepPlans(ctx context.Context, before, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM plans WHERE created_at < $1 AND (expires_at IS NULL OR expires_at <= $2)`, before.UTC(), now.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}
