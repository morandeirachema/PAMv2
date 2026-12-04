package broker

import (
	"context"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
)

type ruleKey struct{}

// withRule marks the execution context with the id of the policy rule whose
// verdict let the call run, so a tool that writes a record of its own (a
// just-in-time grant, Phase 23) can attribute it to the rule, the way an
// approved call attributes it to the approver through ApprovedBy.
func withRule(ctx context.Context, ruleID string) context.Context {
	return context.WithValue(ctx, ruleKey{}, ruleID)
}

// RuleOf returns the id of the rule that allowed the executing call, or "".
func RuleOf(ctx context.Context) string {
	v, _ := ctx.Value(ruleKey{}).(string)
	return v
}

type callerKey struct{}

// callerCtx is what an executing tool may read about the call it serves.
type callerCtx struct {
	id     *agentid.Identity
	callID string
}

// withCaller marks the execution context with the verified identity and the
// call id (Phase 31): a target tool intersects the grants of every agent in a
// delegated identity's chain, and the delegate tool reads the authority it is
// asked to hand on. Nothing in it comes from the call's arguments.
func withCaller(ctx context.Context, id *agentid.Identity, callID string) context.Context {
	return context.WithValue(ctx, callerKey{}, callerCtx{id: id, callID: callID})
}

// IdentityOf returns the identity the executing call runs under, or nil
// outside an execution.
func IdentityOf(ctx context.Context) *agentid.Identity {
	v, _ := ctx.Value(callerKey{}).(callerCtx)
	return v.id
}

// CallIDOf returns the id of the executing call, or "".
func CallIDOf(ctx context.Context) string {
	v, _ := ctx.Value(callerKey{}).(callerCtx)
	return v.callID
}
