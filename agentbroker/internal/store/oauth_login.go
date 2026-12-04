package store

import (
	"context"
	"time"
)

// OAuthLogin is one login an administrator started for an oauth_login
// credential and that waits for the authorization server's callback (Phase
// 48). StateHash is the SHA-256 of the `state` the callback must present: the
// state is a bearer for that one completion, so only its hash is kept.
// CredentialID is the pending credential the consent will connect; it holds
// everything else (the client, the endpoints, whom it is for), sealed or
// public as each needs, so this row carries no secret. ExpiresAt bounds how
// long a consent may take; UsedAt is set by the one callback that wins.
type OAuthLogin struct {
	StateHash    string `json:"-"`
	CredentialID int64  `json:"credential_id"`
	StartedBy    string `json:"started_by"`
	// BrowserHash is the hash of the cookie set on the browser that started
	// the login (Phase 53): the callback completes it only in that browser.
	// "" for a login started before it was kept, which cannot complete.
	BrowserHash string `json:"-"`
	// IssRequired records that the authorization server said every response
	// names its issuer (Phase 56, RFC 9207): a callback without `iss` is then
	// refused. The issuer itself is the credential's AuthIssuer.
	IssRequired bool       `json:"iss_required"`
	ExpiresAt   time.Time  `json:"expires_at"`
	UsedAt      *time.Time `json:"used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// OAuthLoginStore keeps pending logins and completes their credentials.
type OAuthLoginStore interface {
	// CreateOAuthLogin inserts a pending login and assigns CreatedAt;
	// ErrConflict on a duplicate state hash, ErrNotFound when the credential
	// does not exist. Deleting the credential deletes its logins.
	CreateOAuthLogin(ctx context.Context, l *OAuthLogin) error
	// ConsumeOAuthLogin spends a login atomically: across replicas exactly one
	// caller gets the row back. Unknown, expired and spent are the same
	// ErrNotFound, so a caller can build no oracle on the difference.
	ConsumeOAuthLogin(ctx context.Context, stateHash string, now time.Time) (*OAuthLogin, error)
	// ConnectCredential completes an oauth_login credential: the envelope that
	// now holds the refresh token replaces the pending one, the granted scope
	// is recorded and ConnectedAt is set, in one conditional update on the
	// envelope the caller read. ErrConflict when the row holds another
	// envelope or is already connected, ErrNotFound when it is gone.
	ConnectCredential(ctx context.Context, id int64, oldEnc, newEnc, scope string, at time.Time) error
	// SetScopeChallenge records on an oauth_login credential the scopes its
	// upstream said it lacks (Phase 56); ErrNotFound for any other row.
	SetScopeChallenge(ctx context.Context, id int64, scope string) error
	// SweepOAuthLogins deletes every login whose expiry is at or before now and
	// returns the rows, so the caller can drop the credentials that were never
	// connected.
	SweepOAuthLogins(ctx context.Context, now time.Time) ([]OAuthLogin, error)
}
