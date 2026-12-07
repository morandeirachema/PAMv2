package auth

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	serverauth "github.com/morandeirachema/pamv2/internal/auth"
)

func TestMatrix(t *testing.T) {
	cases := []struct {
		role Role
		cap  Capability
		want bool
	}{
		{RoleAdmin, CapManageUsers, true},
		{RoleAdmin, CapCallTool, false},
		{RoleApprover, CapApprove, true},
		{RoleApprover, CapManageTargets, false},
		{RoleAuditor, CapReadAudit, true},
		{RoleAuditor, CapApprove, false},
		{RoleAgent, CapCallTool, true},
		{RoleAgent, CapReadAudit, false},
		{RoleAgent, CapApprove, false},
	}
	for _, c := range cases {
		if got := c.role.Can(c.cap); got != c.want {
			t.Errorf("%s.Can(%s) = %v, want %v", c.role, c.cap, got, c.want)
		}
	}
	if _, err := ParseRole("agent"); err == nil {
		t.Fatal("agent must not be provisionable as a human role")
	}
	if _, err := ParseRole("user"); err == nil {
		t.Fatal("the server's user role connects to targets; it must not be provisionable here")
	}
}

// TestOneVocabularyChangesNoRight proves that taking the server's roles and
// capabilities (PAMv2's Phase 4) moved no right in this program: every role
// it uses holds exactly the capabilities it checks that its own matrix gave,
// written out here as it was, under the names its console and /api/me used.
func TestOneVocabularyChangesNoRight(t *testing.T) {
	before := map[Role][]Capability{
		RoleAdmin:    {CapReadInventory, CapManageTargets, CapManageCredentials, CapManageAgents, CapManageUsers, CapReadAudit, CapApprove},
		RoleApprover: {CapReadInventory, CapReadAudit, CapApprove},
		RoleAuditor:  {CapReadInventory, CapReadAudit},
		RoleAgent:    {CapReadInventory, CapCallTool},
	}
	names := map[Capability]string{
		CapReadInventory: "read_inventory", CapManageTargets: "manage_targets",
		CapManageCredentials: "manage_credentials", CapManageAgents: "manage_agents",
		CapManageUsers: "manage_users", CapReadAudit: "read_audit", CapApprove: "approve",
		CapCallTool: "call_tool",
	}
	for role, held := range before {
		for c := range names {
			if got, want := role.Can(c), slices.Contains(held, c); got != want {
				t.Errorf("%s.Can(%s) = %v, want %v as before", role, c, got, want)
			}
		}
	}
	for c, n := range names {
		if c.String() != n {
			t.Errorf("capability %d is named %q, want %q", int(c), c, n)
		}
	}
	// The types are the server's, so a role here is a role there.
	var _ serverauth.Role = RoleAdmin
	var _ serverauth.Capability = CapManageAgents
	if !serverauth.RoleAdmin.Can(serverauth.CapManageAgents) {
		t.Fatal("the server's admin must manage the agent broker's agents")
	}
}

func TestResolver(t *testing.T) {
	st := memstore.New()
	ctx := context.Background()
	u := &store.User{Username: "alice", Role: "approver", Groups: []string{"sre-oncall"}, TokenHash: TokenHash("alice-token")}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	r := NewResolver("bootstrap-key-0123456789", st)

	p, err := r.Resolve(ctx, "bootstrap-key-0123456789")
	if err != nil || !p.IsAdmin() || !p.Bootstrap {
		t.Fatalf("bootstrap key: %+v %v", p, err)
	}
	p, err = r.Resolve(ctx, "alice-token")
	if err != nil || p.Role != RoleApprover || p.Name != "alice" {
		t.Fatalf("user token: %+v %v", p, err)
	}
	groups := p.ApproverGroups()
	if len(groups) != 3 || groups[2] != "sre-oncall" {
		t.Fatalf("approver groups: %v", groups)
	}
	for _, bad := range []string{"", "nope", "bootstrap-key-012345678"} {
		if _, err := r.Resolve(ctx, bad); err == nil {
			t.Fatalf("key %q accepted", bad)
		}
	}
}

// TestResolverKeepsNoBootstrapKey proves the resolver holds the bootstrap
// key's digest and not the key: nothing it retains contains the key's text,
// and a presented key is still recognised exactly. Comparing the keys
// themselves took a different time for a guess of the right length than for
// one of the wrong length; two digests are always the same length.
func TestResolverKeepsNoBootstrapKey(t *testing.T) {
	const key = "bootstrap-key-0123456789"
	r := NewResolver(key, nil)
	if held := fmt.Sprintf("%+v %s", r, r.apiKeyHash); strings.Contains(held, key) {
		t.Fatalf("the resolver still holds the bootstrap key in the clear: %q", held)
	}
	if len(r.apiKeyHash) != sha256.Size {
		t.Fatalf("the resolver holds %d bytes for the key, want a SHA-256 digest", len(r.apiKeyHash))
	}
	ctx := context.Background()
	if p, err := r.Resolve(ctx, key); err != nil || !p.Bootstrap {
		t.Fatalf("the right key: %+v err %v", p, err)
	}
	for _, wrong := range []string{
		"bootstrap-key-012345678X",  // the right length
		"bootstrap-key-0123456789X", // one longer
		"bootstrap-key-012345678",   // one shorter
		"",
	} {
		if p, err := r.Resolve(ctx, wrong); err == nil {
			t.Fatalf("a wrong key %q resolved to %+v", wrong, p)
		}
	}
	// No key configured: nothing is the bootstrap key, the empty string least of all.
	if p, err := NewResolver("", nil).Resolve(ctx, ""); err == nil {
		t.Fatalf("a resolver with no bootstrap key accepted the empty key: %+v", p)
	}
}
