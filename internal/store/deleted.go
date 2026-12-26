package store

import (
	"context"
	"fmt"
	"time"
)

// PAMv2's Phase 37: a deleted credential that can come back. With
// PAM_DELETED_KEEP_DAYS a deleted target, credential or shared account leaves
// its table for one of its own, in the transaction that deletes it, and stays
// there, still sealed, until a date fixed at that moment. No door reads that
// table: what is in it cannot be reached, only restored or removed.

// The kinds of thing that are kept.
const (
	DeletedTarget        = "target"
	DeletedCredential    = "credential"
	DeletedSharedAccount = "shared_account"
)

// Why a kept item cannot be restored as asked. Each is an ErrConflict.
var (
	ErrRestoreNameTaken     = fmt.Errorf("%w: the name is taken", ErrConflict)
	ErrRestoreTargetGone    = fmt.Errorf("%w: the target it belongs to is not there", ErrConflict)
	ErrRestoreAccountGone   = fmt.Errorf("%w: the shared account it is attached to is not there", ErrConflict)
	ErrRestoreAttachedAgain = fmt.Errorf("%w: the target holds that shared account again", ErrConflict)
	ErrRestorePastDate      = fmt.Errorf("%w: its date has passed", ErrConflict)
)

// Keep asks the store to keep what a deletion takes away.
type Keep struct {
	By    string    // who deletes it
	Until time.Time // when it is gone for good
	// Item is set by the store once something was kept. It stays nil for what
	// is never kept: a credential that was never finished, and an OAuth login.
	Item *DeletedItem
}

type keepKey struct{}

// KeepDeleted marks the deletion made under ctx as one to keep. Without it a
// deletion is final, which is what a create that is rolled back needs.
func KeepDeleted(ctx context.Context, k *Keep) context.Context {
	return context.WithValue(ctx, keepKey{}, k)
}

// KeepOf is the Keep that KeepDeleted set, or nil.
func KeepOf(ctx context.Context) *Keep {
	k, _ := ctx.Value(keepKey{}).(*Keep)
	return k
}

// secretTypeOAuthLogin is the agent broker's OAuth login. It ends at its
// authorization server when it is deleted, so nothing is left to bring back.
const secretTypeOAuthLogin = "oauth_login"

// Keepable reports whether a deleted credential is worth keeping: not an
// OAuth login, and not one whose secret was never set. A zero-standing-
// privilege credential holds none by design, and an attachment reads its
// account's.
func (c *Credential) Keepable() bool {
	switch {
	case c.SecretType == secretTypeOAuthLogin:
		return false
	case c.SharedAccountID != nil, c.SecretType == SecretTypeSSHCA, c.SecretType == SecretTypeDBZSP:
		return true
	}
	return c.SecretEnc != ""
}

// LostAccess is a way in that went with a deleted item and does not come back
// with it: a restore lists them, for an administrator to give again those
// still wanted.
type LostAccess struct {
	// Kind is "grant", "application", "vendor", "endpoint-agent",
	// "rotation-subscription" or "credential-group".
	Kind        string     `json:"kind"`
	SubjectType string     `json:"subject_type,omitempty"`
	Subject     string     `json:"subject"`
	Credential  string     `json:"credential,omitempty"` // the username it was scoped to
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	TimeFrame   string     `json:"time_frame,omitempty"`
	Rights      string     `json:"rights,omitempty"`
	Namespaces  []string   `json:"namespaces,omitempty"`
}

// DeletedItem is what is kept, as it is listed: never a secret.
type DeletedItem struct {
	ID   int64  `json:"id"`
	Kind string `json:"kind"`
	// RefID is the id it had, and has again when it is restored.
	RefID int64 `json:"ref_id"`
	// Name is a target's or an account's name, or a credential's username.
	Name string `json:"name"`
	// TargetID and Target name a credential's target.
	TargetID int64  `json:"target_id,omitempty"`
	Target   string `json:"target,omitempty"`
	// SafeID is the safe a target was in.
	SafeID     *int64 `json:"safe_id,omitempty"`
	SecretType string `json:"secret_type,omitempty"`
	// Credentials is how many credentials are kept with a target.
	Credentials  int          `json:"credentials,omitempty"`
	DeletedBy    string       `json:"deleted_by"`
	DeletedAt    time.Time    `json:"deleted_at"`
	KeepUntil    time.Time    `json:"keep_until"`
	CheckedOutBy []string     `json:"checked_out_by,omitempty"` // who had it checked out then
	Lost         []LostAccess `json:"lost,omitempty"`
	// RemovalBy asked for it to be removed before its date; "" is nobody.
	RemovalBy     string     `json:"removal_by,omitempty"`
	RemovalReason string     `json:"removal_reason,omitempty"`
	RemovalAt     *time.Time `json:"removal_at,omitempty"`
}

// RestoreOptions says how an item comes back.
type RestoreOptions struct {
	Name string    // another name for a target or an account; "" is its own
	At   time.Time // now
}

// Restored is what came back.
type Restored struct {
	Item        DeletedItem `json:"item"`
	Name        string      `json:"name"`
	Credentials int         `json:"credentials"`
	// SafeGone: the target was in a safe that is not there any more.
	SafeGone bool `json:"safe_gone,omitempty"`
	// HomeGone: the account's home target is not there any more.
	HomeGone bool `json:"home_gone,omitempty"`
	// NotBack names the target's attachments whose shared account is gone.
	NotBack []string `json:"not_back,omitempty"`
}

// DeletedSecret is one envelope kept with a deleted item, for -rotate-kek.
type DeletedSecret struct {
	ID              int64
	TargetID        int64
	CredentialID    int64  // 0 for a shared account's own
	SharedAccountID *int64 // the account, or the one its credential was attached to
	SecretEnc       string
}

// AADs are the AADs the envelope may be sealed under, the likeliest first. A
// version kept before its credential joined a shared account is under the
// credential's own.
func (d *DeletedSecret) AADs() []string {
	var out []string
	if d.SharedAccountID != nil {
		out = append(out, SharedAccountAAD(*d.SharedAccountID))
	}
	if d.CredentialID != 0 {
		out = append(out, CredentialAAD(d.TargetID, d.CredentialID))
	}
	return out
}

// DeletedStore holds what was deleted and can come back (PAMv2's Phase 37).
// DeleteTarget, DeleteCredential and DeleteSharedAccount fill it, under a
// context KeepDeleted marked.
type DeletedStore interface {
	// ListDeleted returns every kept item, the latest first.
	ListDeleted(ctx context.Context) ([]DeletedItem, error)
	// GetDeleted returns one, or ErrNotFound.
	GetDeleted(ctx context.Context, id int64) (*DeletedItem, error)
	// RestoreDeleted puts an item back under the ids it had, in one
	// transaction, and forgets it. A target comes back requiring a grant.
	// ErrNotFound, or one of the ErrRestore errors.
	RestoreDeleted(ctx context.Context, id int64, o RestoreOptions) (*Restored, error)
	// AskDeletedRemoval records that by asks to remove an item before its
	// date; ErrConflict when somebody already did.
	AskDeletedRemoval(ctx context.Context, id int64, by, reason string, at time.Time) error
	// RefuseDeletedRemoval clears the request; ErrConflict when there is none.
	RefuseDeletedRemoval(ctx context.Context, id int64) error
	// RemoveDeletedAsked removes an item for good, with its envelopes, only
	// while askedBy's request stands: ErrConflict otherwise.
	RemoveDeletedAsked(ctx context.Context, id int64, askedBy string) error
	// RemoveDeletedPast removes an item whose date has passed at now:
	// ErrConflict while it has not.
	RemoveDeletedPast(ctx context.Context, id int64, now time.Time) error
	// ListDeletedSecrets returns every envelope kept, and
	// UpdateDeletedSecretEnc replaces one (KEK rotation).
	ListDeletedSecrets(ctx context.Context) ([]DeletedSecret, error)
	UpdateDeletedSecretEnc(ctx context.Context, id int64, secretEnc string) error
	// ClearCredentialRestored forgets that a credential, or the shared account
	// it is attached to, has not been checked since it was restored.
	ClearCredentialRestored(ctx context.Context, credentialID int64) error
}
