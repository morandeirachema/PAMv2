package store

import (
	"context"
	"time"
)

// ProofStore keeps what proofs of possession need (Phase 65): which agents
// must present one, and the proofs already used.
type ProofStore interface {
	// SetAgentKeyDPoP sets whether the agent must present a proof and, for a
	// key agent, the thumbprint of the key it must be by. ErrNotFound for an
	// agent that does not exist.
	SetAgentKeyDPoP(ctx context.Context, id int64, required bool, jkt string) error
	// SpendDPoPProof records a proof as used until expiresAt; ErrConflict
	// when that key's proof with that identifier was recorded already. One
	// step, on every replica.
	SpendDPoPProof(ctx context.Context, jkt, jti string, expiresAt time.Time) error
	// SweepDPoPProofs forgets the proofs that expired before a moment.
	SweepDPoPProofs(ctx context.Context, before time.Time) (int, error)
}
