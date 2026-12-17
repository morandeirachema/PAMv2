package store

import (
	"context"
	"time"
)

// SecretTypeEphemeralRole is the agent broker's administrative login that
// makes a role or account for each db_query call (its credential kind
// "ephemeral_role", kept in this table since PAMv2's Phase 5). On the
// server's side it is named only to be refused: no person's session signs in
// as it (PAMv2's Phase 34, at the MySQL gateway).
const SecretTypeEphemeralRole = "ephemeral_role"

// MakesAccounts reports whether this credential is an administrative login
// that makes accounts for others, a provisioner or an agent's
// ephemeral_role, which no session signs in as itself (PAMv2's Phase 34).
func (c Credential) MakesAccounts() bool {
	return c.Provisioner || c.SecretType == SecretTypeEphemeralRole
}

// MySQLAccount is an account PAMv2 made on a mysql target for one person's
// session or one agent's call (PAMv2's Phase 34), recorded before it is made
// and deleted once it is dropped. A row that stays is an account that may
// still be there: the sweep drops it, as the credential that made it.
type MySQLAccount struct {
	ID       int64  `json:"id"`
	TargetID int64  `json:"target_id"`
	Target   string `json:"target"`
	// CredentialID is the administrative login that made it and drops it: a
	// provisioner for a person's session, an ephemeral_role for an agent's
	// call.
	CredentialID int64 `json:"credential_id"`
	// Account and Host are the account's two halves, 'pam_<id>'@'<host>'.
	Account  string `json:"account"`
	Host     string `json:"host"`
	Template string `json:"template"`
	// Addr is the server it was made on, host:port: the sweep drops it
	// there, and says so, dropping nothing, when the target has moved since.
	Addr string `json:"addr"`
	// TLS is how the door that made it verified the server (TLSAny,
	// TLSUpstream, TLSSystemRoots, TLSTargetCA): the sweep, which signs in
	// with the same administrative password, never verifies less.
	TLS string `json:"tls"`
	// Holder is what it was made for: "session:<id>" or "call:<id>".
	Holder string `json:"holder"`
	Actor  string `json:"actor"`
	// CreatedAt is when it was recorded, just before it was made; SeenAt is
	// the last beat of the session or call that holds it. A row the sweep
	// finds unseen for longer than a lease belongs to nobody alive.
	CreatedAt time.Time `json:"created_at"`
	SeenAt    time.Time `json:"seen_at"`
	// Attempts counts the drops that failed, LastError the latest reason,
	// TriedAt when.
	Attempts  int        `json:"attempts"`
	LastError string     `json:"last_error,omitempty"`
	TriedAt   *time.Time `json:"tried_at,omitempty"`
}

// How a door verified the server an account was made on (MySQLAccount.TLS).
const (
	// TLSAny trusted any certificate.
	TLSAny = "any"
	// TLSUpstream verified as PAM_DB_UPSTREAM_CA / _TLS_VERIFY say.
	TLSUpstream = "upstream"
	// TLSSystemRoots verified against the system's roots.
	TLSSystemRoots = "system-roots"
	// TLSTargetCA verified against the target's own CA.
	TLSTargetCA = "target-ca"
)

// MySQLAccountStore records the accounts made per session and per call
// (PAMv2's Phase 34). The record outlives its target and its credential on
// purpose: a row whose account could not be dropped is kept until it is.
type MySQLAccountStore interface {
	// AddMySQLAccount records a, assigning ID, CreatedAt and SeenAt (now);
	// ErrConflict when its account is recorded already.
	AddMySQLAccount(ctx context.Context, a *MySQLAccount) error
	// TouchMySQLAccount sets a row's SeenAt: its holder is alive. ErrNotFound
	// when the row is gone.
	TouchMySQLAccount(ctx context.Context, id int64, at time.Time) error
	// ListMySQLAccounts returns every row, by id.
	ListMySQLAccounts(ctx context.Context) ([]MySQLAccount, error)
	// NoteMySQLAccountFailed counts a drop that failed: Attempts+1, LastError
	// and TriedAt. ErrNotFound when the row is gone.
	NoteMySQLAccountFailed(ctx context.Context, id int64, at time.Time, reason string) error
	// DeleteMySQLAccount forgets an account that is gone; ErrNotFound if absent.
	DeleteMySQLAccount(ctx context.Context, id int64) error
}
