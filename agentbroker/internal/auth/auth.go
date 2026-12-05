// Package auth defines PAMvMCP's identities and role-based access control.
//
// Three human roles and one non-human one:
//
//	admin    — manage targets, credentials, agents, grants and users; read audit; approve
//	approver — read inventory and audit; decide parked tool calls
//	auditor  — read inventory and audit
//	agent    — an AI agent: call brokered tools, list the targets it is granted
//
// Nobody connects THROUGH PAMvMCP except an agent, so there is deliberately no
// "user" role. A Resolver turns a presented human key (the X-API-Key header or
// a bearer token) into a Principal: the bootstrap PAM_API_KEY (→ admin) or a
// per-user token minted by an administrator and stored only as a SHA-256 hash.
// Agent identities are resolved elsewhere (internal/agentid), never here.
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
)

// ErrUnauthorized is returned for any key no resolver recognizes.
var ErrUnauthorized = errors.New("auth: unauthorized")

// Role is one of the profiles.
type Role string

const (
	RoleAdmin    Role = "admin"
	RoleApprover Role = "approver"
	RoleAuditor  Role = "auditor"
	// RoleAgent is assigned only by the agent-identity path, never provisioned
	// as a human user.
	RoleAgent Role = "agent"
)

// ParseRole validates a HUMAN role name.
func ParseRole(s string) (Role, error) {
	switch Role(s) {
	case RoleAdmin, RoleApprover, RoleAuditor:
		return Role(s), nil
	}
	return "", fmt.Errorf("auth: invalid role %q (want admin|approver|auditor)", s)
}

// Capability is a single permission checked at each protected operation.
type Capability int

const (
	CapReadInventory     Capability = iota // list targets, credential metadata, grants
	CapManageTargets                       // create/delete targets
	CapManageCredentials                   // create/delete credentials
	CapManageAgents                        // create/disable/delete agent keys and grants
	CapManageUsers                         // create/delete humans
	CapReadAudit                           // read the audit trail
	CapApprove                             // decide parked tool calls
	CapCallTool                            // invoke a brokered tool (agents)

	capCount // sentinel: keep last
)

// roleCaps is the authoritative role → capability matrix. Check Principal.Can;
// never inline a role name.
var roleCaps = map[Role]map[Capability]bool{
	RoleAdmin: {
		CapReadInventory: true, CapManageTargets: true, CapManageCredentials: true,
		CapManageAgents: true, CapManageUsers: true, CapReadAudit: true, CapApprove: true,
	},
	RoleApprover: {CapReadInventory: true, CapReadAudit: true, CapApprove: true},
	RoleAuditor:  {CapReadInventory: true, CapReadAudit: true},
	RoleAgent:    {CapReadInventory: true, CapCallTool: true},
}

// Can reports whether the role is granted the capability.
func (r Role) Can(c Capability) bool { return roleCaps[r][c] }

var capNames = map[Capability]string{
	CapReadInventory:     "read_inventory",
	CapManageTargets:     "manage_targets",
	CapManageCredentials: "manage_credentials",
	CapManageAgents:      "manage_agents",
	CapManageUsers:       "manage_users",
	CapReadAudit:         "read_audit",
	CapApprove:           "approve",
	CapCallTool:          "call_tool",
}

// String returns the capability's stable snake_case name (the /api/me contract).
func (c Capability) String() string {
	if s, ok := capNames[c]; ok {
		return s
	}
	return "unknown"
}

// Capabilities lists the role's capability names in enum order.
func (r Role) Capabilities() []string {
	out := make([]string, 0, int(capCount))
	for c := CapReadInventory; c < capCount; c++ {
		if r.Can(c) {
			out = append(out, c.String())
		}
	}
	return out
}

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
