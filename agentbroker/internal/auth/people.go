package auth

import (
	"context"
	"errors"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	serverauth "github.com/morandeirachema/pamv2/internal/auth"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

// OwnPeople is this program's own people as the server's resolver reads
// people (PAMv2's Phase 4): each a users row with a token and its expiry,
// active and unrestricted, in one of the three roles this program
// provisions, and no login sessions, which are the server's sign-in's. It is
// the directory of the in-memory store; on PostgreSQL the people are the
// server's, read through the server's store.
func OwnPeople(users store.UserStore) serverauth.Directory { return ownPeople{users} }

type ownPeople struct{ users store.UserStore }

func (d ownPeople) GetUserByTokenHash(ctx context.Context, hash string) (*serverstore.User, error) {
	u, err := d.users.GetUserByTokenHash(ctx, hash)
	if err != nil {
		return nil, err
	}
	return asServerUser(u)
}

func (d ownPeople) GetSessionByTokenHash(context.Context, string) (*serverstore.Session, error) {
	return nil, serverstore.ErrNotFound
}

func (d ownPeople) ListUsersNamed(ctx context.Context, name string) ([]serverstore.User, error) {
	u, err := d.users.GetUserByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	su, err := asServerUser(u)
	if err != nil {
		return nil, nil
	}
	return []serverstore.User{*su}, nil
}

// asServerUser is the row as the server's resolver reads it. A role this
// program does not provision is no person at all, as it was before the
// resolver was the server's: the server's vocabulary would read "user" as
// someone who connects to targets.
func asServerUser(u *store.User) (*serverstore.User, error) {
	if _, err := ParseRole(u.Role); err != nil {
		return nil, serverstore.ErrNotFound
	}
	return &serverstore.User{
		ID: u.ID, Username: u.Username, Role: u.Role, Groups: u.Groups,
		TokenHash: u.TokenHash, TokenExpiresAt: u.TokenExpiresAt, CreatedAt: u.CreatedAt, Active: true,
	}, nil
}
