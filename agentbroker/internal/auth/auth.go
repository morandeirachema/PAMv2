// Package auth resolves the agent broker's human keys into principals.
//
// Its roles and capabilities are the server's (internal/auth) since PAMv2's
// Phase 4: one vocabulary for both programs, so a role means the same rights
// in each. The agent broker provisions three human roles and has one
// non-human one:
//
//	admin    — manage targets, credentials, agents, grants and users; read audit; approve
//	approver — read inventory and audit; decide parked tool calls
//	auditor  — read inventory and audit
//	agent    — an AI agent: call brokered tools, list the targets it is granted
//
// Nobody connects THROUGH the agent broker except an agent, so it does not
// provision the server's "user" role. A Resolver turns a presented human key
// (the X-API-Key header or a bearer token) into a Principal: the bootstrap
// PAM_API_KEY (→ admin) or a per-user token minted by an administrator and
// stored only as a SHA-256 hash. Agent identities are resolved elsewhere
// (internal/agentid), never here.
package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	serverauth "github.com/morandeirachema/pamv2/internal/auth"
)

// ErrUnauthorized is returned for any key no resolver recognizes.
var ErrUnauthorized = errors.New("auth: unauthorized")

// Role is the server's role: the one vocabulary of both programs.
type Role = serverauth.Role

// The roles the agent broker uses.
const (
	RoleAdmin    = serverauth.RoleAdmin
	RoleApprover = serverauth.RoleApprover
	RoleAuditor  = serverauth.RoleAuditor
	// RoleAgent is assigned only by the agent-identity path, never provisioned
	// as a human user.
	RoleAgent = serverauth.RoleAgent
)

// ParseRole validates a HUMAN role name the agent broker provisions. The
// server's "user" role, which connects to targets, is not one of them.
func ParseRole(s string) (Role, error) {
	switch Role(s) {
	case RoleAdmin, RoleApprover, RoleAuditor:
		return Role(s), nil
	}
	return "", fmt.Errorf("auth: invalid role %q (want admin|approver|auditor)", s)
}

// Capability is the server's capability. Its role matrix (Role.Can) is the
// one this program checks; its stable names (Capability.String,
// Role.Capabilities) are the /api/me contract of both programs.
type Capability = serverauth.Capability

// The capabilities the agent broker checks.
const (
	CapReadInventory     = serverauth.CapReadInventory     // list targets, credential metadata, grants
	CapManageTargets     = serverauth.CapManageTargets     // create/delete targets
	CapManageCredentials = serverauth.CapManageCredentials // create/delete credentials
	CapManageAgents      = serverauth.CapManageAgents      // create/disable/delete agent keys and grants
	CapManageUsers       = serverauth.CapManageUsers       // create/delete humans
	CapReadAudit         = serverauth.CapReadAudit         // read the audit trail
	CapApprove           = serverauth.CapApprove           // decide parked tool calls
	CapCallTool          = serverauth.CapCallTool          // invoke a brokered tool (agents)
)

// Principal is the server's (PAMv2's Phase 4): a person resolved here is the
// one the server resolves, with the server's capabilities, custom profiles
// and union of a directory user's roles. Can and IsAdmin answer false for a
// nil principal.
type Principal = serverauth.Principal

// Reserved reports a name that is no person's nor agent's here (gaps G12,
// G80): it collides with the bootstrap principal, a role name a rule's
// `approvers:` resolves by role, or an actor this program writes rows under
// itself: the sweeper's, and `anonymous`, which is what the trail calls a
// caller nobody identified.
func Reserved(name string) bool { return reserved[strings.ToLower(name)] }

var reserved = map[string]bool{"admin": true, "approver": true, "auditor": true, "agent": true, "system": true, "bootstrap": true, "anonymous": true}

// TokenHash is the one hashing function for every bearer the agent broker
// stores (user tokens, agent keys, resume tokens): hex SHA-256, the server's.
func TokenHash(token string) string { return serverauth.TokenHash(token) }

// Bootstrap-key modes (PAM_API_KEY_MODE, Phase 29).
const (
	// BootstrapModeOnly accepts PAM_API_KEY only while no administrator user
	// exists: it mints the first admin and then stops working. The default.
	BootstrapModeOnly = "bootstrap"
	// BootstrapModeAlways keeps the key a permanent administrator (the
	// behaviour before Phase 29); set it on purpose.
	BootstrapModeAlways = "always"
)

// ActionBootstrapRefused is the primary-trail row written (at most once a
// minute per replica) when the bootstrap key is presented after an
// administrator exists.
const ActionBootstrapRefused = store.ActionBootstrapRefused

const (
	bootstrapCheckEvery  = 5 * time.Second
	bootstrapAuditEvery  = time.Minute
	bootstrapRefusedNote = "reason:an administrator exists and PAM_API_KEY is bootstrap only (PAM_API_KEY_MODE=always keeps it)"
)

// Resolver resolves human keys.
type Resolver struct {
	// apiKeyHash is the SHA-256 of the bootstrap key, nil when there is none.
	// The key itself is not kept: a presented key is hashed and the two digests
	// compared, so the comparison takes the same time whatever was presented.
	// Comparing the keys themselves told a caller, by how long it took, whether
	// their guess had the right length.
	apiKeyHash []byte
	users      store.UserStore
	// people is the server's resolver (PAMv2's Phase 4): every key that is
	// not this program's bootstrap key resolves there, over Over's directory.
	people *serverauth.Resolver
	// dir and profiles are what people was built over (Over): who is
	// accountable, and what a role or profile grants, are read there too.
	dir      serverauth.Directory
	profiles serverauth.ProfileSource
	// The bootstrap-only gate (Phase 29): once an administrator exists the
	// bootstrap key is refused. The answer is re-read at most every five
	// seconds per replica; a refusal is written to the trail at most once a
	// minute per replica so a scanner cannot flood it.
	only        bool
	trail       store.AuditStore
	now         func() time.Time
	mu          sync.Mutex
	checkedAt   time.Time
	hasAdmin    bool
	lastRefused time.Time
}

// NewResolver builds a resolver over the bootstrap key and the user store. The
// key is accepted unconditionally until BootstrapOnly is set.
func NewResolver(apiKey string, users store.UserStore) *Resolver {
	r := &Resolver{users: users, now: time.Now}
	if apiKey != "" {
		sum := sha256.Sum256([]byte(apiKey))
		r.apiKeyHash = sum[:]
	}
	if users != nil {
		r.Over(OwnPeople(users), nil)
	}
	return r
}

// Over has the server's resolver read people from dir, and custom profiles
// from profiles when it is not nil. NewResolver starts it over this
// program's own people (OwnPeople). Call it before the resolver serves.
func (r *Resolver) Over(dir serverauth.Directory, profiles serverauth.ProfileSource) *Resolver {
	// No bootstrap key and no break-glass hash: both are handled, or
	// refused, here and not by the server's resolver.
	people, err := serverauth.NewResolver(dir, "", "")
	if err != nil {
		r.people = nil // refuses every person: fail closed
		return r
	}
	if profiles != nil {
		people.WithProfiles(profiles)
	}
	r.people, r.dir, r.profiles = people, dir, profiles
	return r
}

// CapsOf is what a role or a custom profile grants, read as the server reads
// it: the rule that no one grants or manages more than they hold
// (serverauth.Principal.Covers) is checked against it.
func (r *Resolver) CapsOf(ctx context.Context, roleOrProfile string) (serverauth.CapSet, error) {
	if role, err := serverauth.ParseGrantRole(roleOrProfile); err == nil {
		return role.CapabilitySet(), nil
	}
	if r.profiles == nil {
		return nil, ErrUnauthorized
	}
	p, err := r.profiles.GetProfile(ctx, roleOrProfile)
	if err != nil {
		return nil, err
	}
	return serverauth.ParseCapabilities(p.Capabilities)
}

// Accountable reports whether the person called name can still act: a row of
// that name, whatever its case, that is active and not locked. An agent acts
// only while its owner is accountable (PAMv2's Phase 4): a person the server
// deletes, deactivates or locks takes their agents with them, as a deletion
// here always did. An error is no answer, and the caller refuses.
func (r *Resolver) Accountable(ctx context.Context, name string) (bool, error) {
	if r.dir == nil {
		return false, nil
	}
	rows, err := r.dir.ListUsersNamed(ctx, name)
	if err != nil {
		return false, err
	}
	now := r.now()
	for _, u := range rows {
		if strings.EqualFold(u.Username, name) && u.Active && !u.LockedAt(now) {
			return true, nil
		}
	}
	return false, nil
}

// BootstrapOnly makes the bootstrap key valid only while no user with the
// admin role exists; afterwards it is an opaque refusal recorded in trail.
func (r *Resolver) BootstrapOnly(trail store.AuditStore) *Resolver {
	r.only, r.trail = true, trail
	return r
}

// WithClock injects the clock the gate's two timers read (tests).
func (r *Resolver) WithClock(now func() time.Time) *Resolver {
	r.now = now
	return r
}

// Resolve maps a presented key to a Principal or ErrUnauthorized. The bootstrap
// key is compared in constant time; user tokens are looked up by hash.
func (r *Resolver) Resolve(ctx context.Context, key string) (*Principal, error) {
	if key == "" {
		return nil, ErrUnauthorized
	}
	if sum := sha256.Sum256([]byte(key)); len(r.apiKeyHash) > 0 && subtle.ConstantTimeCompare(sum[:], r.apiKeyHash) == 1 {
		if r.only && r.adminExists(ctx) {
			r.refuseBootstrap(ctx)
			return nil, ErrUnauthorized
		}
		return &Principal{Name: "admin", Role: RoleAdmin, Bootstrap: true}, nil
	}
	if r.people == nil {
		return nil, ErrUnauthorized
	}
	p, err := r.people.Resolve(ctx, key)
	if err != nil {
		return nil, ErrUnauthorized
	}
	// Only a whole identity acts here. A token minted for one ceremony (MFA
	// pending or enrolment, a tunnel, a terminal, a watch, a ticket, the
	// extension) is the server's to honour where it was minted for, and the
	// break-glass key is the server's, audited loudly there.
	if p.NarrowScope() != serverauth.ScopeNone || p.BreakGlass {
		return nil, ErrUnauthorized
	}
	return p, nil
}

// adminExists answers "is there a user with the admin role", cached for
// bootstrapCheckEvery. A store that cannot be read counts as "yes": refusing
// the bootstrap key is the closed failure, and every other request fails the
// same way while the store is down.
func (r *Resolver) adminExists(ctx context.Context) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if !r.checkedAt.IsZero() && now.Sub(r.checkedAt) < bootstrapCheckEvery {
		return r.hasAdmin
	}
	r.hasAdmin = true
	if r.users != nil {
		users, err := r.users.ListUsers(ctx)
		if err == nil {
			r.hasAdmin = false
			for _, u := range users {
				if u.Role == string(RoleAdmin) {
					r.hasAdmin = true
					break
				}
			}
		}
	}
	r.checkedAt = now
	return r.hasAdmin
}

// refuseBootstrap records the refusal, at most once per bootstrapAuditEvery.
func (r *Resolver) refuseBootstrap(ctx context.Context) {
	r.mu.Lock()
	now := r.now()
	due := r.lastRefused.IsZero() || now.Sub(r.lastRefused) >= bootstrapAuditEvery
	if due {
		r.lastRefused = now
	}
	r.mu.Unlock()
	if due && r.trail != nil {
		_ = r.trail.AppendAudit(ctx, &store.AuditEvent{Actor: "bootstrap", Action: ActionBootstrapRefused, Detail: bootstrapRefusedNote})
	}
}
