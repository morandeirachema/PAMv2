package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
)

// Phase 58 — request_plan. The broker judges the plan step by step and parks
// it as one approval when a step needs a human (broker/plan.go). This tool is
// what runs when the plan is decided: approved, it opens the plan's window, so
// that each step's call then runs without parking again; reached with nothing
// to approve, it says so and keeps nothing.
type planTool struct{ s *Server }

func (t *planTool) Name() string { return broker.PlanTool }
func (t *planTool) Description() string {
	return "State a plan of exact calls (each tool with its arguments) and why, for a bounded number of minutes. " +
		"Policy judges every step as its call would be judged: a step policy denies refuses the plan; the steps that need a human " +
		"are approved together, once. After the approval (collect it with " + "collect_result" + "), a call whose tool and arguments " +
		"equal a step runs without waiting again, once per step, in the same run, until the window ends. Anything else is judged as always."
}
func (t *planTool) InputSchema() map[string]string { return nil }
func (t *planTool) Capability() auth.Capability    { return auth.CapCallTool }

// RawSchema describes the plan: its purpose, its window, and its steps, whose
// arguments each step's own tool holds to its schema.
func (t *planTool) RawSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"purpose": map[string]any{"type": "string", "description": "why: what the plan is for, as the approver will read it", "maxLength": 500},
			"minutes": map[string]any{"type": "integer", "description": "how long the plan's steps may run once it is approved", "minimum": 1, "maximum": broker.MaxPlanMinutes},
			"steps": map[string]any{
				"type": "array", "maxItems": broker.MaxPlanSteps,
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"tool": map[string]any{"type": "string"},
						"args": map[string]any{"type": "object", "additionalProperties": true},
					},
					"required": []string{"tool"},
				},
			},
		},
		"required": []string{"purpose", "minutes", "steps"},
	}
}

// Execute runs when the broker sends the plan here: once approved (the
// approver is on the context), it opens the plan's window; with nothing to
// approve, it answers that each step may be called as it is.
func (t *planTool) Execute(ctx context.Context, _ *auth.Principal, _ broker.Args) (broker.Result, error) {
	approver, callID := broker.ApprovedBy(ctx), broker.CallIDOf(ctx)
	if approver == "" {
		return broker.Result{Data: map[string]any{"needs_approval": false,
			"note": "policy allows every step of this plan as it is: call each one directly"}}, nil
	}
	p, err := t.s.store.GetPlan(ctx, callID)
	if err != nil {
		return broker.Result{}, errors.New("the plan is no longer on record")
	}
	now := time.Now().UTC()
	expires := now.Add(time.Duration(p.Minutes) * time.Minute)
	if err := t.s.store.ActivatePlan(ctx, callID, approver, now, expires); err != nil {
		return broker.Result{}, fmt.Errorf("the plan could not be opened: %w", err)
	}
	steps := make([]map[string]any, 0, len(p.Steps))
	for _, st := range p.Steps {
		steps = append(steps, map[string]any{"index": st.Index, "tool": st.Tool, "args_sha256": st.ArgsHash, "needs_approval": st.NeedsApproval})
	}
	return broker.Result{Data: map[string]any{"plan": callID, "purpose": p.Purpose, "approved_by": approver, "expires_at": expires, "steps": steps}}, nil
}

// SweepPlans removes the plans asked for over a day ago that are not inside a
// window: never approved, or expired. main's minute ticker calls it.
func SweepPlans(ctx context.Context, st interface {
	SweepPlans(ctx context.Context, before, now time.Time) (int, error)
}, now time.Time) (int, error) {
	return st.SweepPlans(ctx, now.Add(-24*time.Hour), now)
}
