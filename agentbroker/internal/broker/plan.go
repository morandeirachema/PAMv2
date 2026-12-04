package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 58 — approve the plan, not each call. An agent states a plan of exact
// calls with request_plan. The plan is judged as its calls would be: a step
// policy denies refuses the whole plan at once, a step it allows needs nothing,
// and the steps that need a human are parked as ONE approval, which the card
// and the queue show in full. Once approved, a call whose tool, canonical
// arguments and rule equal an unspent step runs without parking again, in the
// plan's run, inside its window, once. Anything else is judged by policy as
// always: a plan never widens what policy allows.

// PlanTool is the native tool an agent states a plan with.
const PlanTool = "request_plan"

// The bounds of a plan.
const (
	MaxPlanSteps   = 20
	MaxPlanMinutes = 120
)

// PlanStore is what the broker needs of plans.
type PlanStore interface {
	CreatePlan(ctx context.Context, p *store.Plan) error
	GetPlan(ctx context.Context, callID string) (*store.Plan, error)
	SpendPlanStep(ctx context.Context, m store.StepMatch, callID string, now time.Time) (string, int, error)
	EndPlan(ctx context.Context, tokenHash, subject string, now time.Time) (*store.Plan, error)
}

// WithPlans turns plans on: request_plan is judged step by step and parked as
// one approval, and an approved plan's steps run without parking again.
func (b *Broker) WithPlans(p PlanStore) *Broker {
	b.plans = p
	return b
}

// planStep is one step as the agent stated it.
type planStep struct {
	Tool string
	Args Args
}

// parsePlan reads a request_plan call's arguments. The tool's schema has
// already held their types; the steps' own arguments are judged later, each
// against its tool.
func parsePlan(args Args) (purpose string, minutes int, steps []planStep, err error) {
	purpose, _ = args["purpose"].(string)
	purpose = strings.TrimSpace(purpose)
	if purpose == "" || len([]rune(purpose)) > 500 {
		return "", 0, nil, errors.New("a plan needs a purpose of at most 500 characters")
	}
	m, ok := args["minutes"].(float64)
	if !ok || m != float64(int(m)) || m < 1 || m > MaxPlanMinutes {
		return "", 0, nil, fmt.Errorf("minutes must be a whole number from 1 to %d", MaxPlanMinutes)
	}
	raw, _ := args["steps"].([]any)
	if len(raw) == 0 || len(raw) > MaxPlanSteps {
		return "", 0, nil, fmt.Errorf("a plan has 1 to %d steps", MaxPlanSteps)
	}
	for i, r := range raw {
		obj, ok := r.(map[string]any)
		if !ok {
			return "", 0, nil, fmt.Errorf("step %d is not an object", i)
		}
		tool, _ := obj["tool"].(string)
		a, _ := obj["args"].(map[string]any)
		if tool == "" {
			return "", 0, nil, fmt.Errorf("step %d names no tool", i)
		}
		if a == nil {
			a = Args{}
		}
		steps = append(steps, planStep{Tool: tool, Args: a})
	}
	return purpose, int(m), steps, nil
}

// judgedStep is a step with what policy says of it.
type judgedStep struct {
	planStep
	decision policy.Decision
}

// judgePlan holds every step to what its call would meet: a tool the caller
// may use and that exists, arguments its schema and its own checks accept,
// and a policy that does not deny it. The reason a step fails is returned.
func (b *Broker) judgePlan(ctx context.Context, id *agentid.Identity, run string, steps []planStep) ([]judgedStep, string, error) {
	out := make([]judgedStep, 0, len(steps))
	for i, st := range steps {
		if st.Tool == PlanTool || policy.ReservedTool(st.Tool) {
			return nil, fmt.Sprintf("step %d: %s cannot be part of a plan", i, st.Tool), nil
		}
		if !id.MayUse(st.Tool) {
			return nil, fmt.Sprintf("step %d: %s", i, ReasonNotDelegated), nil
		}
		tool, known := b.registry.Get(st.Tool)
		if !known {
			return nil, fmt.Sprintf("step %d: unknown tool %s", i, Field(st.Tool, 64)), nil
		}
		if err := ValidateArgs(tool, st.Args); err != nil {
			return nil, fmt.Sprintf("step %d: %v", i, err), nil
		}
		if ck, ok := tool.(ArgChecker); ok {
			if err := ck.CheckArgs(st.Args); err != nil {
				return nil, fmt.Sprintf("step %d: %v", i, err), nil
			}
		}
		// Each step is judged as its call would be now, in this run (Phase
		// 64): what already happened and the run's taint count; a step may
		// still meet a different verdict when it is called, and that verdict
		// governs.
		d, err := b.decide(ctx, id, run, st.Tool, st.Args)
		if err != nil {
			return nil, fmt.Sprintf("step %d (%s) could not be judged: %s", i, st.Tool, refusalOf(err)), err
		}
		if d.Effect == policy.EffectDeny {
			return nil, fmt.Sprintf("step %d (%s) is denied by policy: %s", i, st.Tool, d.Reason), nil
		}
		out = append(out, judgedStep{planStep: st, decision: d})
	}
	return out, "", nil
}

// processPlan is ProcessCall for request_plan.
func (b *Broker) processPlan(ctx context.Context, id *agentid.Identity, c Call, out Outcome) Outcome {
	d, err := b.decide(ctx, id, c.SessionID, c.Tool, c.Args)
	if err != nil {
		b.log.Error("the plan could not be judged; refusing it", "call", out.CallID, "err", err)
		return b.unjudged(ctx, id, c, out, err, "")
	}
	out.RuleID, out.Scope, out.Reason, out.external = d.RuleID, d.Scope, d.Reason, d.External
	b.reportMonitored(ctx, id, c, out.CallID, d)
	if d.Effect == policy.EffectDeny {
		return b.finish(ctx, id, c, out, StatusDenied, d.Reason, false)
	}
	purpose, minutes, steps, err := parsePlan(c.Args)
	if err != nil {
		return b.finish(ctx, id, c, out, StatusFailed, err.Error(), false)
	}
	judged, why, unjudged := b.judgePlan(ctx, id, c.SessionID, steps)
	if unjudged != nil {
		return b.unjudged(ctx, id, c, out, unjudged, why)
	}
	if why != "" {
		return b.finish(ctx, id, c, out, StatusDenied, why, false)
	}
	groups, needs, ttl := planGroups(d, judged)
	rec := make([]store.PlanStep, 0, len(judged))
	for i, st := range judged {
		canon, hash := canonicalArgs(st.Args)
		ps := store.PlanStep{Index: i, Tool: st.Tool, ArgsHash: hash, Args: canon, RuleID: st.decision.RuleID, Approvers: []string{}, ToolVersion: b.toolVersion(st.Tool)}
		if st.decision.Effect == policy.EffectRequireApproval {
			ps.NeedsApproval, ps.Approvers = true, sortedSet(st.decision.Approvers)
		}
		rec = append(rec, ps)
	}
	if needs == 0 {
		// Nothing to approve: the tool answers that each step may be called as
		// it is. No plan is kept.
		return b.execute(ctx, id, c, out)
	}
	if len(groups) == 0 {
		return b.finish(ctx, id, c, out, StatusDenied, "no one group may approve every step of this plan: ask for the steps in separate plans", false)
	}
	if b.plans == nil || b.approvals == nil {
		return b.finish(ctx, id, c, out, StatusFailed, "plans are not available on this server", false)
	}
	// The plan keeps its token's digest, so its agent can end it early with
	// withdraw_call, after collect_result has spent the token too.
	token := newOpaqueToken()
	if err := b.plans.CreatePlan(ctx, &store.Plan{CallID: out.CallID, Agent: id.AgentName, Subject: id.Subject(), RunID: c.SessionID, Purpose: purpose, Minutes: minutes,
		TokenHash: auth.TokenHash(token), Steps: rec}); err != nil {
		b.log.Error("plan not stored; refused", "call", out.CallID, "err", err)
		return b.finish(ctx, id, c, out, StatusFailed, "the plan could not be stored; call refused", false)
	}
	pd := policy.Decision{RuleID: d.RuleID, Effect: policy.EffectRequireApproval, Approvers: groups, Scope: d.Scope, TTL: ttl,
		Reason: fmt.Sprintf("a plan of %d step(s), %d for a human: %s", len(judged), needs, Field(purpose, 200))}
	if pd.RuleID == "" {
		pd.RuleID = PlanTool
	}
	out.RuleID, out.Reason = pd.RuleID, pd.Reason
	return b.parkWith(ctx, id, c, pd, out, token)
}

// ActionPlanEnded is the chain row of a plan its agent ended (Phase 58).
const ActionPlanEnded = store.ActionPlanEnded

// EndPlanByToken ends the requesting agent's approved plan, addressed by the
// resume token its request_plan call returned: the window closes now, and no
// unspent step runs after it. The token is not spent (collect_result may have
// spent it already). The end is chained; false when no approved plan of the
// requester's, still inside its window, has that token.
func (b *Broker) EndPlanByToken(ctx context.Context, requester *agentid.Identity, token string) (Outcome, bool) {
	if b.plans == nil || token == "" {
		return Outcome{}, false
	}
	p, err := b.plans.EndPlan(ctx, auth.TokenHash(token), requester.Subject(), time.Now().UTC())
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			b.log.Error("ending a plan failed", "err", err)
		}
		return Outcome{}, false
	}
	unspent := 0
	for _, st := range p.Steps {
		if st.NeedsApproval && st.UsedAt == nil {
			unspent++
		}
	}
	out := Outcome{CallID: p.CallID, Tool: PlanTool, SessionID: p.RunID, Status: StatusFailed,
		Reason: fmt.Sprintf("plan ended by the requesting agent: %d step(s) not run will not run", unspent)}
	// Ending takes authority away, so it stands even when the row cannot be
	// written; the failure is logged loudly.
	sctx, done := Settled(ctx)
	defer done()
	detail := fmt.Sprintf("plan:%s purpose:%s unspent:%d", Field(p.CallID, 64), Field(p.Purpose, 200), unspent)
	if chain := requester.Chain(); chain != "" {
		detail += " actor_chain:" + chain
	}
	detail += userField(requester)
	if p.RunID != "" {
		detail += " session:" + Field(p.RunID, 64)
	}
	if _, err := b.chain.Append(sctx, store.ChainEvent{Actor: requester.AgentName, OnBehalfOf: requester.OnBehalfOf, Action: ActionPlanEnded, Detail: detail, SessionID: p.RunID}); err != nil {
		b.log.Error("audit chain append failed; the plan is ended all the same", "plan", p.CallID, "err", err)
	}
	return out, true
}

// planGroups is who may approve a plan, in one decision: the approver groups
// every step that needs a human accepts, narrowed by the plan's own rule when
// it asks for a human too. A plan whose steps no single group may approve is
// two plans (groups comes back empty while needs is not 0). ttl is the
// shortest wait any of those rules allows.
func planGroups(d policy.Decision, judged []judgedStep) (groups []string, needs int, ttl time.Duration) {
	narrow := func(by policy.Decision) {
		if needs == 0 {
			groups = slices.Clone(by.Approvers)
		} else {
			groups = slices.DeleteFunc(groups, func(g string) bool { return !slices.Contains(by.Approvers, g) })
		}
		needs++
		if by.TTL > 0 && (ttl == 0 || by.TTL < ttl) {
			ttl = by.TTL
		}
	}
	for _, st := range judged {
		if st.decision.Effect == policy.EffectRequireApproval {
			narrow(st.decision)
		}
	}
	if d.Effect == policy.EffectRequireApproval {
		narrow(d)
	}
	return sortedSet(groups), needs, ttl
}

// sortedSet is a list of groups as a sorted set, never nil.
func sortedSet(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	out = slices.Compact(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// spendPlanStep spends a step of an approved plan for a call policy sent to a
// human: the same subject, in the same run, the same tool, canonical arguments
// and rule, naming the same approver groups. It returns the plan's approver
// and the step, "" when no step covers the call (the call is then parked as
// always).
func (b *Broker) spendPlanStep(ctx context.Context, id *agentid.Identity, c Call, d policy.Decision, argsHash, callID string) (approver, step string) {
	if b.plans == nil {
		return "", ""
	}
	m := store.StepMatch{Subject: id.Subject(), Run: c.SessionID, Tool: c.Tool, ArgsHash: argsHash, RuleID: d.RuleID, Approvers: sortedSet(d.Approvers),
		ToolVersion: b.toolVersion(c.Tool)}
	planID, idx, err := b.plans.SpendPlanStep(ctx, m, callID, time.Now().UTC())
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			b.log.Error("plan steps unreadable; the call is parked", "call", callID, "err", err)
		}
		return "", ""
	}
	p, err := b.plans.GetPlan(ctx, planID)
	if err != nil || p.ApprovedBy == "" {
		b.log.Error("a spent plan step's plan is unreadable; the call is parked", "call", callID, "plan", planID, "err", err)
		return "", ""
	}
	return p.ApprovedBy, fmt.Sprintf("%s#%d", planID, idx)
}

// refusedNow is policy asked again when an approved call is about to run
// (Phase 58), with the agent as the registry now describes it (the
// revalidator refreshes that): "" when the approval still answers what policy
// asks, else why not. Policy may now deny the call, or ask for a human the
// approver is not; a plan is judged again whole, every step, and its approver
// must be one every step that needs a human still accepts.
//
// The second value is what the external decision point said of the call at
// this asking (Phase 68), for the rows that follow. The error is a call that
// could not be judged at all (gap G75): nobody's verdict on it, the agent's
// least of all.
func (b *Broker) refusedNow(ctx context.Context, id *agentid.Identity, c Call, a Approver) (string, string, error) {
	d, err := b.decide(ctx, id, c.SessionID, c.Tool, c.Args)
	if err != nil {
		return "policy, asked again at the approval, could not be: " + refusalOf(err), "", err
	}
	if d.Effect == policy.EffectDeny {
		return "policy, asked again at the approval, denies this call: " + d.Reason, d.External, nil
	}
	if c.Tool == PlanTool && b.plans != nil {
		_, _, steps, err := parsePlan(c.Args)
		if err != nil {
			return "the plan, judged again at its approval, is refused: " + err.Error(), d.External, nil
		}
		judged, why, unjudged := b.judgePlan(ctx, id, c.SessionID, steps)
		if why != "" {
			return "the plan, judged again at its approval, is refused: " + why, d.External, unjudged
		}
		if groups, needs, _ := planGroups(d, judged); needs > 0 && !approverPermitted(a, groups) {
			return fmt.Sprintf("policy, asked again at the approval, wants this plan approved by %s", strings.Join(groups, ", ")), d.External, nil
		}
		return "", d.External, nil
	}
	if d.Effect == policy.EffectRequireApproval && !approverPermitted(a, d.Approvers) {
		return fmt.Sprintf("policy, asked again at the approval, wants this call approved by %s", strings.Join(d.Approvers, ", ")), d.External, nil
	}
	return "", d.External, nil
}

// PlanView is a parked plan as a human reads it before deciding (Phase 58):
// the purpose in the agent's own words, the window, and every step in full,
// with whether it asked for a human.
type PlanView struct {
	// Purpose is what the agent says the plan is for: its words, never an
	// administrator's, shown quoted and labelled as such.
	Purpose string         `json:"purpose"`
	Minutes int            `json:"minutes"`
	Steps   []PlanStepView `json:"steps"`
}

// PlanStepView is one step of a PlanView.
type PlanStepView struct {
	Index         int    `json:"index"`
	Tool          string `json:"tool"`
	Args          Args   `json:"args"`
	Rule          string `json:"rule,omitempty"`
	NeedsApproval bool   `json:"needs_approval"`
}

// PlanOf is the plan a request_plan call asked for, as a human reads it.
func (b *Broker) PlanOf(ctx context.Context, callID string) (*PlanView, error) {
	if b.plans == nil {
		return nil, store.ErrNotFound
	}
	p, err := b.plans.GetPlan(ctx, callID)
	if err != nil {
		return nil, err
	}
	v := &PlanView{Purpose: p.Purpose, Minutes: p.Minutes, Steps: make([]PlanStepView, 0, len(p.Steps))}
	for _, st := range p.Steps {
		var args Args
		if err := json.Unmarshal(st.Args, &args); err != nil || args == nil {
			args = Args{}
		}
		v.Steps = append(v.Steps, PlanStepView{Index: st.Index, Tool: st.Tool, Args: args, Rule: st.RuleID, NeedsApproval: st.NeedsApproval})
	}
	return v, nil
}
