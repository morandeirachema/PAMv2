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
