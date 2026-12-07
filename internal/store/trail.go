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
