package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	serverauth "github.com/morandeirachema/pamv2/internal/auth"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

// People is this program's own people as the server's resolver reads people
// (PAMv2's Phase 4; internal/agents/auth's OwnPeople until Phase 8): each a
// users row with a token and its expiry, active and unrestricted, in one of
// the three roles this program provisions, and no login sessions, which are
// the server's sign-in's. It is the directory of the in-memory store; on
// PostgreSQL the people are the server's, read through the server's store.
func People(users UserStore) serverauth.Directory { return people{users} }

type people struct{ users UserStore }

func (d people) GetUserByTokenHash(ctx context.Context, hash string) (*serverstore.User, error) {
	u, err := d.users.GetUserByTokenHash(ctx, hash)
	if err != nil {
		return nil, err
	}
	return asServerUser(u)
}

func (d people) GetSessionByTokenHash(context.Context, string) (*serverstore.Session, error) {
	return nil, serverstore.ErrNotFound
}

func (d people) ListUsersNamed(ctx context.Context, name string) ([]serverstore.User, error) {
	u, err := d.users.GetUserByName(ctx, name)
	if errors.Is(err, ErrNotFound) {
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
func asServerUser(u *User) (*serverstore.User, error) {
	if _, err := ParseHumanRole(u.Role); err != nil {
		return nil, serverstore.ErrNotFound
	}
	return &serverstore.User{
		ID: u.ID, Username: u.Username, Role: u.Role, Groups: u.Groups,
		TokenHash: u.TokenHash, TokenExpiresAt: u.TokenExpiresAt, CreatedAt: u.CreatedAt, Active: true,
	}, nil
}

// ParseHumanRole validates a HUMAN role name this program provisions: admin,
// approver or auditor. The server's "user" role, which connects to targets,
// is not one of them, and "agent" is assigned only by the agent-identity
// path.
func ParseHumanRole(s string) (serverauth.Role, error) {
	switch r := serverauth.Role(s); r {
	case serverauth.RoleAdmin, serverauth.RoleApprover, serverauth.RoleAuditor:
		return r, nil
	}
	return "", fmt.Errorf("auth: invalid role %q (want admin|approver|auditor)", s)
}

// ReservedName reports a name that is no person's nor agent's here (gaps
// G12, G80): it collides with the bootstrap principal, a role name a rule's
// `approvers:` resolves by role, or an actor this program writes rows under
// itself: the sweeper's, and `anonymous`, which is what the trail calls a
// caller nobody identified.
func ReservedName(name string) bool { return reserved[strings.ToLower(name)] }

var reserved = map[string]bool{"admin": true, "approver": true, "auditor": true, "agent": true, "system": true, "bootstrap": true, "anonymous": true}
