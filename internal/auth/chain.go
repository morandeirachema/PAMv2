package auth

import (
	"context"
	"errors"
	"strings"
)

// ChainAuthenticator tries each authenticator in order and returns the first
// successful Principal. It is used when more than one identity source is
// enabled (e.g. on-prem AD and Entra ID). A source that returns ErrUnauthorized
// is skipped; any other error (network, misconfig) is returned immediately so
// it is not silently masked.
type ChainAuthenticator struct {
	authenticators []Authenticator
}

// NewChain returns a single Authenticator for the given sources: nil for none,
// the sole element for one, or a chain for several.
func NewChain(auths ...Authenticator) Authenticator {
	nonNil := auths[:0]
	for _, a := range auths {
		if a != nil {
			nonNil = append(nonNil, a)
		}
	}
	switch len(nonNil) {
	case 0:
		return nil
	case 1:
		return nonNil[0]
	default:
		return &ChainAuthenticator{authenticators: append([]Authenticator{}, nonNil...)}
	}
}

// Authenticate tries each source in order, returning the first success. An
// ErrUnauthorized from a source is skipped; any other error is returned at once.
func (c *ChainAuthenticator) Authenticate(ctx context.Context, username, password string) (*Principal, error) {
	for _, a := range c.authenticators {
		p, err := a.Authenticate(ctx, username, password)
		if err == nil {
			return p, nil
		}
		if !errors.Is(err, ErrUnauthorized) {
			return nil, err
		}
	}
	return nil, ErrUnauthorized
}

// CanonicalName is the one spelling of a person's name: lower-case, without
// surrounding spaces. Since PAMv2's Phase 9 (finding CX) every sign-in source
// names its Principal with it (a password typed at a directory, RADIUS, Entra,
// OIDC, SAML) and every person's name is stored in it (a user row, a grant or
// safe membership naming a user, a second factor, a session), so one person is
// one name however a source spells them, and what is kept per person is found
// by it. Migration 0082 renamed the rows stored before.
func CanonicalName(typed string) string {
	return strings.ToLower(strings.TrimSpace(typed))
}
