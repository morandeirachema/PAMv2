package store

import (
	"context"
	"time"
)

// PendingDrop is a per-call SQL Server login (Phase 60), recorded before it
// is created and kept until it is dropped: a row that outlives its call is a
// login a sweep must drop. LastError is what the last drop said.
type PendingDrop struct {
	ID           int64      `json:"id"`
	TargetID     int64      `json:"target_id"`
	CredentialID int64      `json:"credential_id"`
	Login        string     `json:"login"`
	CallID       string     `json:"call_id"`
	CreatedAt    time.Time  `json:"created_at"`
	Attempts     int        `json:"attempts"`
	LastError    string     `json:"last_error,omitempty"`
	LastTryAt    *time.Time `json:"last_try_at,omitempty"`
}

// PendingDropStore keeps the per-call logins not yet dropped (Phase 60).
type PendingDropStore interface {
	// AddPendingDrop records a login about to be created; ErrConflict for a
	// login already recorded.
	AddPendingDrop(ctx context.Context, d *PendingDrop) error
	// ListPendingDrops returns every row, oldest first.
	ListPendingDrops(ctx context.Context) ([]PendingDrop, error)
	// ClaimPendingDrop takes a row for one retry: it counts the attempt and
	// stamps it now, if it was not tried since staleBefore. ErrConflict when
	// it was (another replica has it), ErrNotFound when it is gone.
	ClaimPendingDrop(ctx context.Context, id int64, now, staleBefore time.Time) error
	// NotePendingDropFailed records why a drop failed.
	NotePendingDropFailed(ctx context.Context, id int64, reason string) error
	// DeletePendingDrop forgets a login that is gone; ErrNotFound when the
	// row already is.
	DeletePendingDrop(ctx context.Context, id int64) error
}
