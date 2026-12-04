package api

import (
	"context"
	"fmt"

	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
)

// onRedacted is the broker's hook for a result that lost secret-shaped values
// (Phase 21). The event goes to the primary trail under the agent and to the
// alert channel: a tool that hands credentials back is seen, not just scrubbed.
func (s *Server) onRedacted(ctx context.Context, agent, tool, callID string, n int) {
	s.audit(ctx, agent, broker.ActionResultRedacted, fmt.Sprintf("call:%s tool:%s redactions:%d", callID, broker.Field(tool, 64), n))
	s.alert(ctx, broker.ActionResultRedacted, agent, fmt.Sprintf("%d secret-shaped value(s) removed from the result of %s (call %s)", n, tool, callID))
	s.riskCheck(ctx, agent) // Phase 24: a redaction is a signal
}
