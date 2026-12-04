package store

import (
	"context"
	"time"
)

// SignInState is a sign-in a human started and the identity provider has not
// yet sent back (Phase 52). The state the callback presents is a bearer for
// that one completion, so only its hash is kept; BrowserHash is the hash of
// the cookie set on the browser that started it, which the callback must
// present too; UserID is the human the proof is for. UsedAt is set by the one
// conditional update that spends it.
type SignInState struct {
	StateHash   string `json:"-"`
	BrowserHash string `json:"-"`
	UserID      int64  `json:"user_id"`
	Issuer      string `json:"issuer"`
	// IssRequired records that the provider said every authorization
	// response names its issuer (Phase 56, RFC 9207): a callback without
	// `iss` is then refused.
	IssRequired bool       `json:"iss_required"`
	ExpiresAt   time.Time  `json:"expires_at"`
	UsedAt      *time.Time `json:"used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// SignInStateStore keeps pending sign-ins (Phase 52).
type SignInStateStore interface {
	// CreateSignInState inserts one; ErrNotFound when the user does not
	// exist, ErrConflict for a state hash already used.
	CreateSignInState(ctx context.Context, s *SignInState) error
	// ConsumeSignInState spends the state whose hash is stateHash, once, by
	// exactly one caller, and returns it; unknown, expired and spent are one
	// ErrNotFound.
	ConsumeSignInState(ctx context.Context, stateHash string, now time.Time) (*SignInState, error)
	// SweepSignInStates deletes the states that expired before now, spent
	// or not, and counts them.
	SweepSignInStates(ctx context.Context, now time.Time) (int, error)
}
