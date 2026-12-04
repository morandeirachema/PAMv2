package store

import (
	"context"
	"time"
)

// BackchannelRequest is one question put, or waiting to be put, to one
// approver's authenticator about one parked call (Phase 67): a request of
// OpenID Client-Initiated Backchannel Authentication, in poll mode, at the
// issuer where the approver proved Subject.
//
// A row is made when the call is parked and lives until the question is
// answered, fails, or the call leaves the queue. Asking marks the one
// question an approver's authenticator holds at a time: a second call's row
// for the same approver waits its turn. AuthReqEnc is the provider's
// auth_req_id, sealed under BackchannelAAD and "" until the provider
// acknowledged the request; NextAt is when the row is next due, and the
// claim that hands it to one replica pushes it forward.
type BackchannelRequest struct {
	ID       int64  `json:"id"`
	CallID   string `json:"call_id"`
	Approver string `json:"approver"`
	Issuer   string `json:"issuer"`
	// Subject is the subject Approver proved at Issuer: what the provider is
	// hinted with, and who the provider must say answered.
	Subject    string `json:"subject"`
	AuthReqEnc string `json:"-"`
	Asking     bool   `json:"asking"`
	// Interval is the seconds the provider asks between polls.
	Interval int       `json:"interval"`
	NextAt   time.Time `json:"next_at"`
	// AskedAt is when the provider acknowledged the request; nil before.
	AskedAt *time.Time `json:"asked_at,omitempty"`
	// ExpiresAt is never later than the parked call's own expiry, nor than
	// the provider's lifetime for the request once it is known.
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// BackchannelAAD binds a sealed auth_req_id to the call and the approver it
// was issued for.
func BackchannelAAD(callID, approver string) string {
	return "backchannel:" + callID + ":" + approver
}

// BackchannelStore keeps the questions put to approvers' authenticators
// (Phase 67).
type BackchannelStore interface {
	// CreateBackchannelRequest inserts a request and assigns ID and
	// CreatedAt; ErrConflict when the call already has one for the approver.
	CreateBackchannelRequest(ctx context.Context, r *BackchannelRequest) error
	// ClaimBackchannelRequests hands out the requests due at now (NextAt at
	// or before it, not expired), the longest due first, at most limit, and
	// pushes each one's NextAt to now+lease: across replicas a request goes
	// to exactly one claimer until its lease runs out. Ordered by id.
	ClaimBackchannelRequests(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]BackchannelRequest, error)
	// BeginBackchannelAsk marks request id as the one question its approver
	// is being asked. ErrConflict when another request of the same approver
	// is marked (across replicas exactly one wins); ErrNotFound when the
	// request is gone. Marking a request already marked is no error.
	BeginBackchannelAsk(ctx context.Context, id int64) error
	// SaveBackchannelRequest writes what a step learned of request r.ID: its
	// AuthReqEnc, Interval, NextAt, AskedAt and ExpiresAt. ErrNotFound when
	// the request is gone.
	SaveBackchannelRequest(ctx context.Context, r *BackchannelRequest) error
	// TakeBackchannelRequest deletes request id and returns it: across
	// replicas exactly one caller gets the row, every other ErrNotFound. It
	// is the claim that lets an answer decide at most once.
	TakeBackchannelRequest(ctx context.Context, id int64) (*BackchannelRequest, error)
	// DeleteBackchannelRequests drops every request of a call (it was
	// decided, or left the queue) and returns how many went.
	DeleteBackchannelRequests(ctx context.Context, callID string) (int, error)
	// ListBackchannelRequests returns every request, ordered by id.
	ListBackchannelRequests(ctx context.Context) ([]BackchannelRequest, error)
	// SweepBackchannelRequests deletes every request whose expiry is at or
	// before now in one statement and returns how many went.
	SweepBackchannelRequests(ctx context.Context, now time.Time) (int, error)
}
