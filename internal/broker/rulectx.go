package broker

import "context"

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
