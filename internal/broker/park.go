package broker

import (
	"context"

	"github.com/morandeirachema/pamvmcp/internal/agentid"
	"github.com/morandeirachema/pamvmcp/internal/policy"
)

// park handles a require_approval decision. In Phase 2 the call is recorded as
// pending and chained; the human decision, the resume token and the execution
// on approval arrive with Phase 4, which replaces this function.
func (b *Broker) park(ctx context.Context, id *agentid.Identity, c Call, d policy.Decision, out Outcome) Outcome {
	out.ApprovalID = out.CallID
	return b.finish(ctx, id, c, out, StatusPendingApproval, d.Reason, false)
}
