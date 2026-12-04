package store

import (
	"context"
	"encoding/json"
	"time"
)

// Plan is an agent's stated plan of exact calls (Phase 58): the request_plan
// call that asked for it (and, when a step needs a human, was parked as one
// approval), who asked, in which run, why, and for how long once approved.
type Plan struct {
	CallID     string     `json:"call_id"`
	Agent      string     `json:"agent"`
	Subject    string     `json:"-"`
	RunID      string     `json:"run,omitempty"`
	Purpose    string     `json:"purpose"`
	Minutes    int        `json:"minutes"`
	ApprovedBy string     `json:"approved_by,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	// TokenHash is the digest of the resume token the plan was parked with:
	// its agent ends the approved plan with that token (EndPlan).
	TokenHash string     `json:"-"`
	CreatedAt time.Time  `json:"created_at"`
	Steps     []PlanStep `json:"steps"`
}

// PlanStep is one exact call of a plan: the tool, the digest of its canonical
// arguments and the arguments themselves, the rule policy matched for it when
// the plan was asked for, and the approver groups that rule names when it asks
// for a human (NeedsApproval). A step is spent by the one call that runs it.
type PlanStep struct {
	Index         int             `json:"index"`
	Tool          string          `json:"tool"`
	ArgsHash      string          `json:"args_sha256"`
	Args          json.RawMessage `json:"args"`
	RuleID        string          `json:"rule_id,omitempty"`
	Approvers     []string        `json:"approvers,omitempty"`
	NeedsApproval bool            `json:"needs_approval"`
	// ToolVersion is the version of the step's tool when the plan was asked
	// (gap G71): a step is spent only under it.
	ToolVersion string     `json:"tool_version,omitempty"`
	UsedAt      *time.Time `json:"used_at,omitempty"`
	UsedBy      string     `json:"used_by,omitempty"`
}

// StepMatch is what a call must be to spend a plan's step: the same subject,
// in the same run, the same tool and canonical arguments, under the same rule,
// which names the same approver groups. A rule changed since the approval to
// name other approvers is a new question for a human (Phase 58: policy is
// asked again when an approved call runs), so its step is not spent.
type StepMatch struct {
	Subject   string
	Run       string
	Tool      string
	ArgsHash  string
	RuleID    string
	Approvers []string // compared as a set
	// ToolVersion is the version of the call's tool now (gap G71).
	ToolVersion string
}

// PlanStore keeps plans and spends their steps.
type PlanStore interface {
	// CreatePlan inserts a plan with its steps; ErrConflict for a call id
	// already used.
	CreatePlan(ctx context.Context, p *Plan) error
	// GetPlan returns a plan with its steps; ErrNotFound for none.
	GetPlan(ctx context.Context, callID string) (*Plan, error)
	// ActivatePlan records the approval and opens the window, once:
	// ErrConflict when the plan is approved already, ErrNotFound when gone.
	ActivatePlan(ctx context.Context, callID, approvedBy string, at, expires time.Time) error
	// SpendPlanStep spends, for callID, an unused step that needed a human,
	// of an approved plan of the match's subject in its run still inside its
	// window, whose tool, arguments digest, rule and approver groups are the
	// match's; it returns the plan's call id and the step's index.
	// ErrNotFound when there is none; two calls racing for one step get it
	// once.
	SpendPlanStep(ctx context.Context, m StepMatch, callID string, now time.Time) (string, int, error)
	// EndPlan closes, at now, the window of the approved plan of subject
	// parked with the token whose digest is tokenHash, and returns it with its
	// steps: no unspent step runs after it. ErrNotFound when no such plan of
	// that subject is approved and still inside its window.
	EndPlan(ctx context.Context, tokenHash, subject string, now time.Time) (*Plan, error)
	// DeletePlan removes a plan and its steps (a plan withdrawn or denied).
	DeletePlan(ctx context.Context, callID string) error
	// SweepPlans removes the plans created before `before` that are not
	// inside a window (never approved, or expired), and counts them.
	SweepPlans(ctx context.Context, before, now time.Time) (int, error)
}
