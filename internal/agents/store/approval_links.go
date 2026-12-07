package store

import (
	"context"
	"time"
)

// ApprovalLink is one signed decision link minted for one human and one parked
// call (Phase 38). The link itself is a bearer — whoever holds it decides as
// Approver, once — so only its SHA-256 (JTI) is stored, like every other
// bearer PAMvMCP keeps. ExpiresAt is never later than the parked call's own
// expiry; UsedAt is set by the one spend that wins.
type ApprovalLink struct {
	JTI       string     `json:"-"`
	CallID    string     `json:"call_id"`
	Approver  string     `json:"approver"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// ApprovalLinkStore keeps decision links (Phase 38).
type ApprovalLinkStore interface {
	// CreateApprovalLink inserts a link and assigns CreatedAt; ErrConflict on a
	// duplicate JTI.
	CreateApprovalLink(ctx context.Context, l *ApprovalLink) error
	// PeekApprovalLink returns a spendable link without spending it: known,
	// unexpired at now and unused. Unknown, expired and spent are the same
	// ErrNotFound, so a caller can build no oracle on the difference.
	PeekApprovalLink(ctx context.Context, jti string, now time.Time) (*ApprovalLink, error)
	// ConsumeApprovalLink spends a link atomically: across replicas exactly one
	// caller gets the row back; every other one gets ErrNotFound.
	ConsumeApprovalLink(ctx context.Context, jti string, now time.Time) (*ApprovalLink, error)
	// DeleteApprovalLinks drops every link of a call (it was decided, or left
	// the queue) and returns how many went.
	DeleteApprovalLinks(ctx context.Context, callID string) (int, error)
	// SweepApprovalLinks deletes every link whose expiry is at or before now in
	// one statement and returns how many went.
	SweepApprovalLinks(ctx context.Context, now time.Time) (int, error)
}
