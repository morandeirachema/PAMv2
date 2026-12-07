package store

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/morandeirachema/pamv2/internal/auditchain"
)

// OpenTrail makes the audit trail the one trail, chained by c (PAMv2's Phase
// 6): its first row, written only when the trail has none, opens it and names
// the head of the chain before it, the server's keyed chain (ChainKeyed), so
// that the two verify as one record; then every AppendAudit is a row of it.
// Calling it on an open trail only sets the chain.
func OpenTrail(ctx context.Context, st Store, c *auditchain.Chain) error {
	head, err := st.GetChainHead(ctx)
	if err != nil {
		return fmt.Errorf("the audit trail's head: %w", err)
	}
	if head == nil {
		before := "chain_before:none"
		if h, err := st.GetAuditHead(ctx); err != nil {
			return fmt.Errorf("the keyed chain's head: %w", err)
		} else if h != nil {
			before = fmt.Sprintf("chain_before:%d:%s", h.ID, hex.EncodeToString(h.HMAC))
		}
		if _, err := c.Append(ctx, auditchain.Event{Actor: "system", Action: TrailOpenedAction, Detail: before}); err != nil {
			return fmt.Errorf("opening the audit trail: %w", err)
		}
	}
	st.SetTrail(c)
	return nil
}

// JoinFrozenChain names in the one trail, once, the head of the chain the
// server's own broker wrote until PAMv2's Phase 5, which nothing writes since
// (PAMv2's Phase 6): as the opening row names the keyed chain's and the agent
// broker's joining row names its own, so that the old chain's tail cannot be
// cut unseen. The chain itself stays readable and verifiable as a record.
func JoinFrozenChain(ctx context.Context, st Store, c *auditchain.Chain) error {
	h, err := st.GetBrokerAuditHead(ctx)
	if err != nil || h == nil {
		return err
	}
	rows, err := st.FindChain(ctx, ChainQuery{Action: TrailJoinedAction, Contains: []string{FrozenChainField + ":"}, Limit: 1})
	if err != nil || len(rows) > 0 {
		return err
	}
	_, err = c.Append(ctx, auditchain.Event{Actor: "system", Action: TrailJoinedAction,
		Detail: fmt.Sprintf("%s:%d:%s", FrozenChainField, h.ID, hex.EncodeToString(h.HMAC))})
	return err
}

// FrozenChainField names, in a joining row's detail, the head of the chain
// the server's own broker wrote until PAMv2's Phase 5.
const FrozenChainField = "server_broker_chain_before"
