package broker

import (
	"context"
	"errors"
	"fmt"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/authzen"
	"github.com/morandeirachema/pamv2/internal/agents/policy"
)

// Phase 68 — an external decision point. With one configured, every call
// PAMvMCP's own policy does not deny is put to it as well, as an AuthZEN
// access evaluation shaped by the AuthZEN MCP binding, and both must permit.
// It is asked where the engine is asked for a call that is being made
// (decide): the first judgement, each step of a plan, and the second asking
// when an approved call is about to run. A what-if and a replay (DecideAt)
// ask nobody outside.
//
// The decision point can only refuse. It is never asked about a call policy
// denies, and its permit leaves the engine's verdict as it was, an approval
// still to be had included. Its denial denies. No answer, for whatever
// reason, refuses the call: what cannot be asked is not allowed.

// DecisionPoint answers access evaluations; an *authzen.Client is one.
type DecisionPoint interface {
	Evaluate(ctx context.Context, r authzen.Request) (authzen.Decision, error)
}

// WithDecisionPoint has every call policy does not deny evaluated by p as
// well. sendArgs puts the call's arguments in the question
// (`context.arguments`); without it the decision point is told who, which
// tool and under which rule, and nothing of what the call carries.
func (b *Broker) WithDecisionPoint(p DecisionPoint, sendArgs bool) *Broker {
	b.pdp, b.pdpArgs = p, sendArgs
	return b
}

// ErrDecisionPoint is a call that could not be judged because the external
// decision point gave no answer to act on. The call is refused.
var ErrDecisionPoint = errors.New("broker: the external decision point gave no answer")

const (
	// ReasonDecisionPoint is what an agent is told when the decision point
	// denied its call; reasonNoDecisionPoint when it could not be asked.
	ReasonDecisionPoint   = "denied by the external decision point"
	reasonNoDecisionPoint = "the external decision point could not be asked; call refused"
	// PolicyPDPDenied and PolicyPDPFailed are the PolicyEvents of a call the
	// decision point denied, and of one it gave no answer about.
	PolicyPDPDenied = "pdp_denied"
	PolicyPDPFailed = "pdp_failed"
	// The marks a row of the chain carries of what the decision point said.
	pdpPermit = "pdp:permit"
	pdpDeny   = "pdp:deny"
)

// refusalOf is what an agent is told of a call that could not be judged.
func refusalOf(err error) string {
	if errors.Is(err, ErrDecisionPoint) {
		return reasonNoDecisionPoint
	}
	return reasonPolicyState
}

// What the record says of a call nobody could judge.
const (
	stoppedNoDecisionPoint = "the external decision point gave no answer; the call was not judged"
	stoppedNoPolicyState   = "the state policy reads was unavailable; the call was not judged"
)

// unjudged ends a call that could not be judged: the state policy reads was
// unavailable, or the external decision point gave no answer. The agent is
// told it failed and why. The record says it was stopped (gap G75): an
// outage on the operator's side is not something the agent did, so it is
// chained as `broker.tool_call.stopped`, as a call the kill switch or a
// disabled target stopped is, and no risk score counts it.
func (b *Broker) unjudged(ctx context.Context, id *agentid.Identity, c Call, out Outcome, err error, why string) Outcome {
	out.stopped, out.stopReason = true, stoppedNoPolicyState
	if errors.Is(err, ErrDecisionPoint) {
		out.stopReason = stoppedNoDecisionPoint
	}
	if why == "" {
		why = refusalOf(err)
	}
	return b.finish(ctx, id, c, out, StatusFailed, why, false)
}

type judgedCallKey struct{}

// withJudgedCall names the call being judged, for the record of what a
// decision point said of it.
func withJudgedCall(ctx context.Context, callID string) context.Context {
	return context.WithValue(ctx, judgedCallKey{}, callID)
}

func judgedCall(ctx context.Context) string {
	id, _ := ctx.Value(judgedCallKey{}).(string)
	return id
}

// question is the access evaluation of a call, by the AuthZEN MCP binding's
// default mapping of tools/call (Draft 1): the subject is the identity the
// credential names, the person when the session is somebody's and the agent
// when it acts on its own; the action is `tools/call`; the resource is the
// tool; `context.agent` is the agent. What PAMvMCP knows beyond that rides
// under `context.pamvmcp`.
func (b *Broker) question(id *agentid.Identity, run, tool string, args Args, d policy.Decision) authzen.Request {
	subject := authzen.Entity{Type: "identity", ID: id.AgentName, Properties: map[string]any{"kind": "agent"}}
	if id.User != "" {
		subject = authzen.Entity{Type: "identity", ID: id.User, Properties: map[string]any{"kind": "user"}}
		if id.UserIssuer != "" {
			subject.Properties["issuer"] = id.UserIssuer
		}
	}
	own := map[string]any{"owner": id.OnBehalfOf, "rule": d.RuleID, "effect": string(d.Effect)}
	for k, v := range map[string]string{"run": run, "agent_kind": id.AgentKind, "environment": id.Environment, "actor_chain": id.Chain()} {
		if v != "" {
			own[k] = v
		}
	}
	if proof := id.Proof(); proof != "" {
		own["proof"] = proof
	}
	r := authzen.Request{Subject: subject, Action: authzen.Action{Name: "tools/call"}, Resource: authzen.Entity{Type: "tool", ID: tool},
		Context: map[string]any{"agent": id.AgentName, "pamvmcp": own}}
	if b.pdpArgs {
		if args == nil {
			args = Args{}
		}
		r.Context["arguments"] = map[string]any(args)
	}
	return r
}

// external puts a call the engine did not deny to the decision point. A
// permit returns the engine's verdict marked; a denial returns a denial;
// no answer is ErrDecisionPoint.
func (b *Broker) external(ctx context.Context, id *agentid.Identity, run, tool string, args Args, d policy.Decision) (policy.Decision, error) {
	if b.pdp == nil || id == nil || d.Effect == policy.EffectDeny {
		return d, nil
	}
	ans, err := b.pdp.Evaluate(ctx, b.question(id, run, tool, args, d))
	ev := PolicyEvent{CallID: judgedCall(ctx), Run: run, Tool: tool, RuleID: d.RuleID, Effect: string(d.Effect), Request: ans.RequestID}
	if err != nil {
		b.log.Error("the external decision point gave no answer; refusing the call", "tool", tool, "request", ans.RequestID, "err", err)
		ev.Kind, ev.Reason = PolicyPDPFailed, err.Error()
		b.policyEvent(ctx, id, ev)
		return policy.Decision{}, fmt.Errorf("%w: %v", ErrDecisionPoint, err)
	}
	mark := " pdp_request:" + Field(ans.RequestID, 64)
	if !ans.Permit {
		ev.Kind, ev.Reason = PolicyPDPDenied, ans.Reason
		b.policyEvent(ctx, id, ev)
		// The rule that would have let the call through stays on the record;
		// nothing of its allowance does.
		return policy.Decision{RuleID: d.RuleID, Scope: d.Scope, Effect: policy.EffectDeny, Reason: ReasonDecisionPoint,
			Monitored: d.Monitored, External: pdpDeny + mark}, nil
	}
	d.External = pdpPermit + mark
	return d, nil
}
