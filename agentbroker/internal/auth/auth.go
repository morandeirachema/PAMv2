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
	"encoding/hex"
	"errors"
	"fmt"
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

// Principal is a resolved identity.
type Principal struct {
	Name string
	Role Role
	// Groups are the approver groups a human belongs to (User.Groups).
	Groups []string
	// Bootstrap marks the PAM_API_KEY administrator, who has no user row.
	Bootstrap bool
}

// Can reports whether the principal holds the capability.
func (p *Principal) Can(c Capability) bool { return p != nil && p.Role.Can(c) }

// IsAdmin reports the built-in superuser role.
func (p *Principal) IsAdmin() bool { return p != nil && p.Role == RoleAdmin }

// ApproverGroups is the membership set a policy rule's `approvers:` is matched
// against: the human's own name, their role name and their groups.
func (p *Principal) ApproverGroups() []string {
	out := []string{p.Name, string(p.Role)}
	return append(out, p.Groups...)
}

// TokenHash is the one hashing function for every bearer PAMvMCP stores (user
// tokens, agent keys, resume tokens): hex SHA-256.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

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
	return r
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
	if r.users == nil {
		return nil, ErrUnauthorized
	}
	u, err := r.users.GetUserByTokenHash(ctx, TokenHash(key))
	if err != nil {
		return nil, ErrUnauthorized
	}
	role, err := ParseRole(u.Role)
	if err != nil {
		return nil, ErrUnauthorized
	}
	return &Principal{Name: u.Username, Role: role, Groups: u.Groups}, nil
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
