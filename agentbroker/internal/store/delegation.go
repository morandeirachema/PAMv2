package store

import (
	"context"
	"encoding/json"
	"time"
)

// Delegation is one delegated bearer (Phase 31): an orchestrating agent (the
// parent) handed a registered child agent a short-lived credential narrowed to
// a subset of the tools the parent itself may call. The bearer is stored only
// as its SHA-256 and returned once. ActorChain is every agent the authority
// passed through, root first and the child last (`orch>worker`), the RFC 8693
// `act` nesting written flat; ParentDelegation is the delegation the parent
// itself held when it delegated (0 for a root delegation), so revoking or
// expiring any link ends everything below it. RootOwner is the human
// accountable for the root agent when the delegation was issued; the identity
// reads the current owner, so an owner transfer moves four-eyes as it does for
// a key.
type Delegation struct {
	ID               int64      `json:"id"`
	TokenHash        string     `json:"-"`
	Parent           string     `json:"parent"`
	ParentDelegation int64      `json:"parent_delegation,omitempty"`
	Child            string     `json:"child"`
	Tools            []string   `json:"tools"`
	ActorChain       string     `json:"actor_chain"`
	RootOwner        string     `json:"root_owner"`
	CallID           string     `json:"call_id,omitempty"`
	ExpiresAt        time.Time  `json:"expires_at"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevokedBy        string     `json:"revoked_by,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	// SessionUser is the human behind the root session the authority came
	// from (Phase 47), "" when the root agent acted on its own. Every link of
	// a chain carries the same one; the child's identity reads it from here,
	// since the child presents this bearer and never the human's token.
	SessionUser string `json:"session_user,omitempty"`
	// SessionUserIssuer is the issuer whose token named SessionUser (Phase
	// 50); it travels with the user down the chain.
	SessionUserIssuer string `json:"session_user_issuer,omitempty"`
	// Actors are the actors the root session's token passed through before
	// the root agent (Phase 62; see ParkedCall.Actors). Every link carries
	// the same list, and the child's rows record it.
	Actors string `json:"actors,omitempty"`
}

// Delegation states, as Status reports them.
const (
	DelegationLive    = "live"
	DelegationRevoked = "revoked"
	DelegationExpired = "expired"
)

// Live is the single definition of "this delegation still counts" on its own:
// not revoked and not past its expiry. Whether the bearer authenticates also
// depends on every ancestor and every agent in the chain (agentid).
func (d Delegation) Live(now time.Time) bool { return d.Status(now) == DelegationLive }

// Status is the lifecycle view: revoked beats expired beats live.
func (d Delegation) Status(now time.Time) string {
	switch {
	case d.RevokedAt != nil:
		return DelegationRevoked
	case !now.Before(d.ExpiresAt):
		return DelegationExpired
	}
	return DelegationLive
}

// MarshalJSON adds the computed status, as AgentKey does.
func (d Delegation) MarshalJSON() ([]byte, error) {
	type plain Delegation
	return json.Marshal(struct {
		plain
		Status string `json:"status"`
	}{plain(d), d.Status(time.Now())})
}

// DelegationStore persists delegations (Phase 31).
type DelegationStore interface {
	// CreateDelegation assigns ID and CreatedAt; ErrConflict on a duplicate
	// token hash.
	CreateDelegation(ctx context.Context, d *Delegation) error
	GetDelegation(ctx context.Context, id int64) (*Delegation, error)
	// GetDelegationByTokenHash returns the row whatever its state (the
	// verifier decides, as for keys); an empty hash is ErrNotFound.
	GetDelegationByTokenHash(ctx context.Context, hash string) (*Delegation, error)
	// ListDelegations returns every row, oldest first.
	ListDelegations(ctx context.Context) ([]Delegation, error)
	// RevokeDelegation stamps revoked_at and revoked_by; ErrNotFound for an
	// unknown id, ErrConflict when already revoked.
	RevokeDelegation(ctx context.Context, id int64, by string, at time.Time) error
	// SweepExpiredDelegations deletes every row whose expiry is at or before
	// now and returns what it deleted, so the caller can audit each one.
	SweepExpiredDelegations(ctx context.Context, now time.Time) ([]Delegation, error)
}
