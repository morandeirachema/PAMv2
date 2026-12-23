package broker

import (
	"context"

	"github.com/morandeirachema/pamv2/internal/vault"
)

// MarkOpened records a plaintext the executing tool used (an injected header
// value, a token it minted) so that the broker removes it from whatever the
// tool hands back (Phase 21). What the vault opens during the call it notes by
// itself (vault.Opened). Outside a brokered execution it does nothing.
func MarkOpened(ctx context.Context, plaintext string) { vault.MarkOpened(ctx, plaintext) }
