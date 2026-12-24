package store

import (
	"context"
	"fmt"
	"time"
)

// RotationSubscription is an address an administrator asked PAMv2 to tell
// when a credential rotates (PAMv2's Phase 26): the credentials of one target,
// or of every target a label selector matches. It learns that a secret
// changed and never the secret. SecretEnc is the secret the receiver shares
// with PAMv2 to verify each notice, sealed by the vault under
// RotationSubscriptionAAD and shown once, when the subscription is made.
type RotationSubscription struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
	// TargetID or Selector, exactly one: the target whose credentials are
	// watched, or a label selector over targets ("env=prod").
	TargetID  *int64    `json:"target_id,omitempty"`
	Selector  string    `json:"selector,omitempty"`
	SecretEnc string    `json:"-"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// Covers reports whether a rotation on the target with this id and these
// labels is one the subscription asked to be told of.
func (s RotationSubscription) Covers(targetID int64, labels string) bool {
	if s.TargetID != nil {
		return *s.TargetID == targetID
	}
	return s.Selector != "" && LabelSelectorMatches(s.Selector, labels)
}

// RotationSubscriptionAAD binds a subscription's shared secret to its row.
func RotationSubscriptionAAD(id int64) string {
	return fmt.Sprintf("rotation-subscription:%d", id)
}

// RotationNotice is one notice owed to one subscription: that a credential
// rotated, when, and what started it. It is written by the store in the same
// step as the rotation (RotateCredentialSecret, SwapCredentialSecret), so a
// rotation the vault holds is a notice that will be sent, whatever happens to
// the process in between. It carries no secret and no sealed form of one.
type RotationNotice struct {
	ID             int64  `json:"id"`
	SubscriptionID int64  `json:"subscription_id"`
	CredentialID   int64  `json:"credential_id"`
	TargetID       int64  `json:"target_id"`
	Target         string `json:"target"`
	Username       string `json:"username"`
	// SharedAccount names the shared account the credential attaches
	// (PAMv2's Phase 18); "" for a credential with a secret of its own.
	SharedAccount string    `json:"shared_account,omitempty"`
	RotatedAt     time.Time `json:"rotated_at"`
	// Cause is what started the rotation (RotationCause).
	Cause string `json:"cause"`
	// Attempts counts the deliveries tried; NextAttempt is when the next is
	// due. DeliveredAt or GaveUpAt, once set, ends it.
	Attempts    int        `json:"attempts"`
	NextAttempt time.Time  `json:"next_attempt"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
	GaveUpAt    *time.Time `json:"gave_up_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

// What started a rotation, as a notice says it.
const (
	RotationCauseSchedule      = "schedule"
	RotationCauseCheckIn       = "check-in"
	RotationCauseAdministrator = "administrator"
	RotationCauseGroup         = "credential-group"
	RotationCauseSessionEnd    = "session-end"
	RotationCauseAgentBroker   = "agent-broker"
	RotationCauseReconcile     = "reconcile"
	// RotationCauseSet: the secret had been changed on the target by hand, and
	// an administrator vaulted the one the target has.
	RotationCauseSet = "set-by-hand"
	// RotationCauseUnsaid is the cause of a rotation whose caller named none.
	RotationCauseUnsaid = "rotation"
)

type rotationCauseKey struct{}

// WithRotationCause says, for the rotation writes made under ctx, what
// started the rotation: the store copies it into the notices it writes.
func WithRotationCause(ctx context.Context, cause string) context.Context {
	return context.WithValue(ctx, rotationCauseKey{}, cause)
}

// RotationCause is the cause WithRotationCause set, or RotationCauseUnsaid.
func RotationCause(ctx context.Context) string {
	if c, _ := ctx.Value(rotationCauseKey{}).(string); c != "" {
		return c
	}
	return RotationCauseUnsaid
}

type rotationUntoldKey struct{}

// WithoutRotationNotice marks the rotation writes made under ctx as ones
// nobody is told of: a write that swaps an envelope without the account's
// secret changing for anybody who holds a copy. The one there is, is an OAuth
// login's refresh token, which its server replaces at every use.
func WithoutRotationNotice(ctx context.Context) context.Context {
	return context.WithValue(ctx, rotationUntoldKey{}, true)
}

// RotationUntold reports whether ctx carries WithoutRotationNotice.
func RotationUntold(ctx context.Context) bool {
	untold, _ := ctx.Value(rotationUntoldKey{}).(bool)
	return untold
}

// RotationNoticeStore holds the subscriptions and the notices owed to them
// (PAMv2's Phase 26). The notices themselves are written by
// CredentialStore.RotateCredentialSecret and AgentInventoryStore's
// SwapCredentialSecret, with the secret they replace.
type RotationNoticeStore interface {
	// CreateRotationSubscription inserts a subscription, populating ID and
	// CreatedAt. ErrConflict when its name is taken; ErrNotFound when it
	// names a target that does not exist.
	CreateRotationSubscription(ctx context.Context, s *RotationSubscription) error
	// SetRotationSubscriptionSecret stores the sealed shared secret, which is
	// sealed under the row's id and so after the row is made; ErrNotFound if
	// absent.
	SetRotationSubscriptionSecret(ctx context.Context, id int64, secretEnc string) error
	// GetRotationSubscription returns one subscription, or ErrNotFound.
	GetRotationSubscription(ctx context.Context, id int64) (*RotationSubscription, error)
	// ListRotationSubscriptions returns every subscription, by ID.
	ListRotationSubscriptions(ctx context.Context) ([]RotationSubscription, error)
	// DeleteRotationSubscription removes a subscription and the notices owed
	// to it, sent or not; ErrNotFound if absent.
	DeleteRotationSubscription(ctx context.Context, id int64) error
	// ListRotationNotices returns the newest notices first, at most limit
	// (all of them when limit <= 0).
	ListRotationNotices(ctx context.Context, limit int) ([]RotationNotice, error)
	// DueRotationNotices returns the notices neither delivered nor given up
	// whose next attempt is due at now, oldest first, at most limit.
	DueRotationNotices(ctx context.Context, now time.Time, limit int) ([]RotationNotice, error)
	// SaveRotationNoticeAttempt records the outcome of a delivery attempt:
	// the count, when the next is due, and the delivery or the giving up
	// when either ended it; ErrNotFound if absent.
	SaveRotationNoticeAttempt(ctx context.Context, n *RotationNotice) error
}

type groupsRoleGuardKey struct{}

// WithGroupsRoleGuard makes UpdateUserGroups refuse (ErrConflict) a row whose
// role, read while the row is held, is not role: for a caller that decided
// from the row's role that it may change the row's groups, and must not if
// the role changed between its decision and the change (FM, the review of
// 2026-12-16: a SCIM key for groups, which may not touch a privileged
// person).
func WithGroupsRoleGuard(ctx context.Context, role string) context.Context {
	return context.WithValue(ctx, groupsRoleGuardKey{}, role)
}

// GroupsRoleGuard is the role WithGroupsRoleGuard named, if any.
func GroupsRoleGuard(ctx context.Context) (string, bool) {
	role, ok := ctx.Value(groupsRoleGuardKey{}).(string)
	return role, ok
}
