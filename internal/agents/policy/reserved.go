package policy

// The tools a standard MCP client finishes an approval with (Phase 45). The
// front door answers them itself, before the broker's loop and without a
// rule: an agent may always collect or withdraw a call it parked, and their
// one argument is a bearer that must reach neither the chain nor the argument
// store. So the two names are reserved. No rule may name them (Load refuses
// the policy), nothing can be registered under them (broker.Registry), and an
// upstream tool, brokered as `<target>__<tool>`, cannot spell them.
const (
	ToolCollectResult = "collect_result"
	ToolWithdrawCall  = "withdraw_call"
)

// ReservedTool reports whether name is one the front door answers without
// policy.
func ReservedTool(name string) bool {
	return name == ToolCollectResult || name == ToolWithdrawCall
}
