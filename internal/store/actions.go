package store

// The broker's lifecycle action names live here, in the store package, because
// both the broker (which writes them) and the stores (which aggregate runs by
// them, in Go and in SQL) need the same literal and store cannot import broker.
// broker re-exports them under its own names; nothing else should re-type them.
const (
	ActionToolCallRequested = "broker.tool_call.requested"
	ActionToolCallExecuted  = "broker.tool_call.executed"
	ActionToolCallPending   = "broker.tool_call.pending_approval"
	ActionToolCallDenied    = "broker.tool_call.denied"
	ActionToolCallFailed    = "broker.tool_call.failed"
	ActionToolCallWithdrawn = "broker.tool_call.withdrawn"
	ActionToolCallResumed   = "broker.tool_call.resumed"
	// ActionToolCallStopped is a call the engaged kill switch refused (Phase 22,
	// gap G41): the agent is told `denied`, but the row is not a policy verdict
	// and not the agent's doing, so nothing that counts denials counts it.
	ActionToolCallStopped = "broker.tool_call.stopped"
	ActionApprovalGranted = "broker.approval.granted"
	ActionApprovalDenied  = "broker.approval.denied"
	ActionApprovalRefused = "broker.approval.refused"
	ActionApprovalExpired = "broker.approval.expired"
	// ActionResultRedacted is the primary-trail row written under the agent
	// when secret-shaped values were removed from a result (Phase 21).
	ActionResultRedacted = "broker.result.redacted"
	// The api layer's refusals, written to the primary trail under the agent.
	// They live here because the risk score (Phase 24) counts them by actor and
	// risk cannot import api; api re-exports the two containment names.
	ActionCommandBlocked  = "command.blocked"
	ActionRateLimited     = "agent.rate_limited"
	ActionBudgetExhausted = "agent.budget_exhausted"
	// ActionSignerRotated is the chain row that hands the head signer over to a
	// new key (Phase 29): its detail names the new public key and the previous
	// signer's endorsement, and its id is where the new signer starts.
	ActionSignerRotated = "audit.signer_rotated"
	// The read-only administration MCP surface (Phase 30): every tool call a
	// human's assistant makes, and the refusal when it exceeds the call rate.
	// Here because the rate is counted from these rows by actor.
	ActionAdminMCPToolCall    = "admin_mcp.tool_call"
	ActionAdminMCPRateLimited = "admin_mcp.rate_limited"
)

// RunDecidedActions are the events that settle a parked call, so Pending is
// pending_approval events minus these, never below zero.
var RunDecidedActions = []string{ActionApprovalGranted, ActionApprovalDenied, ActionApprovalExpired, ActionToolCallWithdrawn}
