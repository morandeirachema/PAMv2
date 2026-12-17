package store

import (
	"context"
	"time"
)

// SSHKeyScan is the latest scan of one target's authorized_keys files (PAMv2's
// Phase 28): when, by which credential, and what it could not read. A scan
// replaces the one before: the keys standing now are what matters, and the
// trail keeps each scan's counts.
type SSHKeyScan struct {
	TargetID     int64     `json:"target_id"`
	Target       string    `json:"target"`
	ScannedAt    time.Time `json:"scanned_at"`
	CredentialID int64     `json:"credential_id"`
	// Unreadable is "account file" for each file the credential could not read.
	Unreadable []string `json:"unreadable"`
	Partial    bool     `json:"partial"`
	BadLines   int      `json:"bad_lines"`
}

// DiscoveredSSHKey is one key standing on one account of a target, as the
// latest scan found it. Public material only: the fingerprint, the type and
// size, the line's options and comment.
type DiscoveredSSHKey struct {
	ID            int64  `json:"id"`
	TargetID      int64  `json:"target_id"`
	Account       string `json:"account"`
	Privileged    bool   `json:"privileged"`
	File          string `json:"file"`
	Fingerprint   string `json:"fingerprint"`
	KeyType       string `json:"key_type"`
	Bits          int    `json:"bits"`
	Options       string `json:"options,omitempty"`
	Comment       string `json:"comment,omitempty"`
	From          bool   `json:"from"`
	Command       bool   `json:"command"`
	CertAuthority bool   `json:"cert_authority"`
	// Managed names what makes PAMv2 manage the key ("credential:<id>",
	// "ssh-ca"), or "".
	Managed string `json:"managed,omitempty"`
}

// SSHKeyStore keeps the latest key scan of each target (PAMv2's Phase 28).
type SSHKeyStore interface {
	// ReplaceSSHKeyScan stores a target's scan and its keys in place of the
	// ones before, in one step; ErrNotFound when the target is gone.
	ReplaceSSHKeyScan(ctx context.Context, scan SSHKeyScan, keys []DiscoveredSSHKey) error
	// ListSSHKeyScans returns every target's latest scan, by target id.
	ListSSHKeyScans(ctx context.Context) ([]SSHKeyScan, error)
	// ListDiscoveredSSHKeys returns the keys of one target (targetID > 0) or
	// of all, by target then id.
	ListDiscoveredSSHKeys(ctx context.Context, targetID int64) ([]DiscoveredSSHKey, error)
}

// SSHKeyRemoval is a request to remove one standing key from one account's
// file on a target (PAMv2's Phase 35), and what came of it. One person asks,
// another decides; PAMv2 removes exactly the lines holding that key, through
// the target's vaulted login, and scans the target again.
type SSHKeyRemoval struct {
	ID          int64     `json:"id"`
	TargetID    int64     `json:"target_id"`
	Target      string    `json:"target"`
	Account     string    `json:"account"`
	File        string    `json:"file"`
	Fingerprint string    `json:"fingerprint"`
	Reason      string    `json:"reason,omitempty"`
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
	// DecidedBy is the second person, who approved or refused it.
	DecidedBy string     `json:"decided_by,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	// State is one of the SSHKeyRemoval* states.
	State string `json:"state"`
	// Result says what the removal did: the lines it removed, and what the
	// scan after it found; or why it failed.
	Result     string     `json:"result,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// The states of a key removal: pending, then refused, or approved and then
// removed or failed.
const (
	SSHKeyRemovalPending  = "pending"
	SSHKeyRemovalApproved = "approved"
	SSHKeyRemovalRefused  = "refused"
	SSHKeyRemovalRemoved  = "removed"
	SSHKeyRemovalFailed   = "failed"
)

// SSHKeyRemovalStore keeps the requests to remove a standing key (PAMv2's
// Phase 35).
type SSHKeyRemovalStore interface {
	// CreateSSHKeyRemoval inserts r as pending, assigning ID, Target and
	// RequestedAt; ErrNotFound when the target is gone, ErrConflict when a
	// removal of the same key from the same file is pending or approved.
	CreateSSHKeyRemoval(ctx context.Context, r *SSHKeyRemoval) error
	// GetSSHKeyRemoval returns one removal, or ErrNotFound.
	GetSSHKeyRemoval(ctx context.Context, id int64) (*SSHKeyRemoval, error)
	// ListSSHKeyRemovals returns every removal, newest first.
	ListSSHKeyRemovals(ctx context.Context) ([]SSHKeyRemoval, error)
	// DecideSSHKeyRemoval moves a pending removal to approved (approve) or
	// refused, by decider at now: ErrConflict when it is not pending, so two
	// decisions never both take effect.
	DecideSSHKeyRemoval(ctx context.Context, id int64, decider string, approve bool, now time.Time) error
	// FinishSSHKeyRemoval moves an approved removal to removed or failed
	// with its result: ErrConflict when it is not approved.
	FinishSSHKeyRemoval(ctx context.Context, id int64, state, result string, now time.Time) error
}
