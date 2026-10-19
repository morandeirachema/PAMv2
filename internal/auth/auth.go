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

	"github.com/morandeirachema/pamvmcp/internal/store"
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

// Resolver resolves human keys.
type Resolver struct {
	apiKey []byte
	users  store.UserStore
}

// NewResolver builds a resolver over the bootstrap key and the user store.
func NewResolver(apiKey string, users store.UserStore) *Resolver {
	return &Resolver{apiKey: []byte(apiKey), users: users}
}

// Resolve maps a presented key to a Principal or ErrUnauthorized. The bootstrap
// key is compared in constant time; user tokens are looked up by hash.
func (r *Resolver) Resolve(ctx context.Context, key string) (*Principal, error) {
	if key == "" {
		return nil, ErrUnauthorized
	}
	if len(r.apiKey) > 0 && subtle.ConstantTimeCompare([]byte(key), r.apiKey) == 1 {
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
