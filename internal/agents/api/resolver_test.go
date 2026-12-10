package api_test

// The agent broker's resolver (PAMv2's Phase 8): the server's, as
// api.NewResolver sets it for this program's doors. These were the tests of
// internal/agents/auth, the shim it replaced.

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/auth"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	servermem "github.com/morandeirachema/pamv2/internal/store/memstore"
)

func TestMatrix(t *testing.T) {
	cases := []struct {
		role auth.Role
		cap  auth.Capability
		want bool
	}{
		{auth.RoleAdmin, auth.CapManageUsers, true},
		{auth.RoleAdmin, auth.CapCallTool, false},
		{auth.RoleApprover, auth.CapApprove, true},
		{auth.RoleApprover, auth.CapManageTargets, false},
		{auth.RoleAuditor, auth.CapReadAudit, true},
		{auth.RoleAuditor, auth.CapApprove, false},
		{auth.RoleAgent, auth.CapCallTool, true},
		{auth.RoleAgent, auth.CapReadAudit, false},
		{auth.RoleAgent, auth.CapApprove, false},
	}
	for _, c := range cases {
		if got := c.role.Can(c.cap); got != c.want {
			t.Errorf("%s.Can(%s) = %v, want %v", c.role, c.cap, got, c.want)
		}
	}
	if _, err := store.ParseHumanRole("agent"); err == nil {
		t.Fatal("agent must not be provisionable as a human role")
	}
	if _, err := store.ParseHumanRole("user"); err == nil {
		t.Fatal("the server's user role connects to targets; it must not be provisionable here")
	}
}

// TestOneVocabularyChangesNoRight proves that taking the server's roles and
// capabilities (PAMv2's Phase 4) moved no right in this program: every role
// it uses holds exactly the capabilities it checks that its own matrix gave,
// written out here as it was, under the names its console and /api/me used.
func TestOneVocabularyChangesNoRight(t *testing.T) {
	before := map[auth.Role][]auth.Capability{
		auth.RoleAdmin:    {auth.CapReadInventory, auth.CapManageTargets, auth.CapManageCredentials, auth.CapManageAgents, auth.CapManageUsers, auth.CapReadAudit, auth.CapApprove},
		auth.RoleApprover: {auth.CapReadInventory, auth.CapReadAudit, auth.CapApprove},
		auth.RoleAuditor:  {auth.CapReadInventory, auth.CapReadAudit},
		auth.RoleAgent:    {auth.CapReadInventory, auth.CapCallTool},
	}
	names := map[auth.Capability]string{
		auth.CapReadInventory: "read_inventory", auth.CapManageTargets: "manage_targets",
		auth.CapManageCredentials: "manage_credentials", auth.CapManageAgents: "manage_agents",
		auth.CapManageUsers: "manage_users", auth.CapReadAudit: "read_audit", auth.CapApprove: "approve",
		auth.CapCallTool: "call_tool",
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
	var _ auth.Role = auth.RoleAdmin
	var _ auth.Capability = auth.CapManageAgents
	if !auth.RoleAdmin.Can(auth.CapManageAgents) {
		t.Fatal("the server's admin must manage the agent broker's agents")
	}
}

func TestResolver(t *testing.T) {
	st := memstore.New()
	ctx := context.Background()
	u := &store.User{Username: "alice", Role: "approver", Groups: []string{"sre-oncall"}, TokenHash: auth.TokenHash("alice-token")}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	r := api.NewResolver("bootstrap-key-0123456789", st)

	p, err := r.Resolve(ctx, "bootstrap-key-0123456789")
	if err != nil || !p.IsAdmin() || !p.Bootstrap {
		t.Fatalf("bootstrap key: %+v %v", p, err)
	}
	p, err = r.Resolve(ctx, "alice-token")
	if err != nil || p.Role != auth.RoleApprover || p.Name != "alice" {
		t.Fatalf("user token: %+v %v", p, err)
	}
	// A rule's approvers: admits roles and groups, never a person's name
	// (PAMv2's Phase 4, the server's rule): a name lives where someone who
	// manages people can create it.
	groups := p.ApproverGroups()
	if !slices.Equal(groups, []string{"approver", "sre-oncall"}) {
		t.Fatalf("approver groups: %v", groups)
	}
	for _, bad := range []string{"", "nope", "bootstrap-key-012345678"} {
		if _, err := r.Resolve(ctx, bad); err == nil {
			t.Fatalf("key %q accepted", bad)
		}
	}
}

// TestResolverKeepsNoBootstrapKey proves the resolver holds the bootstrap
// key's digest and not the key (the server's resolver, whose own tests check
// the digest): nothing it retains contains the key's text,
// and a presented key is still recognised exactly. Comparing the keys
// themselves took a different time for a guess of the right length than for
// one of the wrong length; two digests are always the same length.
func TestResolverKeepsNoBootstrapKey(t *testing.T) {
	const key = "bootstrap-key-0123456789"
	r := api.NewResolver(key, nil)
	if held := fmt.Sprintf("%+v", r); strings.Contains(held, key) {
		t.Fatalf("the resolver still holds the bootstrap key in the clear: %q", held)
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
	if p, err := api.NewResolver("", nil).Resolve(ctx, ""); err == nil {
		t.Fatalf("a resolver with no bootstrap key accepted the empty key: %+v", p)
	}
}

// TestResolverIsTheServers proves that a person here is resolved by the
// server's resolver (PAMv2's Phase 4), over this program's own people and,
// with Over, over the server's: the principal is the server's, a row's lock,
// deactivation and token expiry refuse it, a custom profile's capabilities
// hold, and a token minted for one ceremony, or the break-glass key's
// session, does not act here at all.
func TestResolverIsTheServers(t *testing.T) {
	ctx := context.Background()

	// This program's own people.
	own := memstore.New()
	if err := own.CreateUser(ctx, &store.User{Username: "ada", Role: "approver", Groups: []string{"sre"}, TokenHash: auth.TokenHash("ada-token")}); err != nil {
		t.Fatal(err)
	}
	r := api.NewResolver("bootstrap-key-0123456789", own)
	p, err := r.Resolve(ctx, "ada-token")
	if err != nil {
		t.Fatal(err)
	}
	var _ *auth.Principal = p
	if p.Role != auth.RoleApprover || !p.Can(auth.CapApprove) || p.Can(auth.CapManageAgents) || !slices.Equal(p.ApproverGroups(), []string{"approver", "sre"}) {
		t.Fatalf("own person: %+v, approver groups %v", p, p.ApproverGroups())
	}

	// The server's people, as Over reads them.
	srv := servermem.New()
	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	for _, u := range []serverstore.User{
		{Username: "sam", Role: "admin", Active: true, TokenHash: auth.TokenHash("sam-token")},
		{Username: "off", Role: "admin", TokenHash: auth.TokenHash("off-token")},
		{Username: "lou", Role: "admin", Active: true, LockedReason: "left", LockedUntil: &future, TokenHash: auth.TokenHash("lou-token")},
		{Username: "old", Role: "admin", Active: true, TokenExpiresAt: &past, TokenHash: auth.TokenHash("old-token")},
		{Username: "pat", Role: "agent-keeper", Active: true, TokenHash: auth.TokenHash("pat-token")},
	} {
		if err := srv.CreateUser(ctx, &u); err != nil {
			t.Fatal(err)
		}
		if u.Username == "off" { // deactivated, as SCIM deprovisioning does
			if err := srv.UpdateUserActive(ctx, u.ID, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := srv.CreateProfile(ctx, &serverstore.Profile{Name: "agent-keeper", Capabilities: []string{"read_inventory", "manage_agents"}}); err != nil {
		t.Fatal(err)
	}
	for scope, token := range map[string]string{
		"": "full", auth.SessionScopeMFAPending: "mfa", auth.SessionScopeEnroll: "enroll",
		auth.SessionScopeExtension: "ext", auth.SessionScopeWatch: "watch",
		auth.SessionScopeBreakGlass: "glass", auth.SessionScopeRDP: "rdp",
	} {
		if err := srv.CreateSession(ctx, &serverstore.Session{Username: "sam", Role: "admin", Scope: scope, TokenHash: auth.TokenHash(token), ExpiresAt: future}); err != nil {
			t.Fatal(err)
		}
	}
	r = api.NewResolver("bootstrap-key-0123456789", own).Over(srv, srv)
	if p, err := r.Resolve(ctx, "sam-token"); err != nil || !p.IsAdmin() || !p.Can(auth.CapManageAgents) {
		t.Fatalf("a server admin's token: %+v %v", p, err)
	}
	if p, err := r.Resolve(ctx, "full"); err != nil || p.Name != "sam" || !p.IsAdmin() {
		t.Fatalf("a full session of the server's sign-in: %+v %v", p, err)
	}
	if p, err := r.Resolve(ctx, "pat-token"); err != nil || !p.Can(auth.CapManageAgents) || p.Can(auth.CapManageUsers) || p.IsAdmin() {
		t.Fatalf("a custom profile's capabilities: %+v %v", p, err)
	}
	for _, refused := range []string{"off-token", "lou-token", "old-token", "mfa", "enroll", "ext", "watch", "glass", "rdp", "ada-token"} {
		if p, err := r.Resolve(ctx, refused); err == nil {
			t.Errorf("%s resolved as %+v; it must be refused here", refused, p)
		}
	}
	// The bootstrap key is still this program's own.
	if p, err := r.Resolve(ctx, "bootstrap-key-0123456789"); err != nil || !p.Bootstrap || !p.IsAdmin() {
		t.Fatalf("bootstrap key: %+v %v", p, err)
	}
}

// TestAPersonalTokenActsHereToo is PAMv2's Phase 11 at this program's doors:
// over the server's people, a token a person made for themselves resolves to
// them, with their rights, until it expires.
func TestAPersonalTokenActsHereToo(t *testing.T) {
	ctx := context.Background()
	srv := servermem.New()
	if err := srv.CreateUser(ctx, &serverstore.User{Username: "pia", Role: "approver", Active: true, TokenHash: auth.TokenHash("pia-token")}); err != nil {
		t.Fatal(err)
	}
	for name, exp := range map[string]time.Time{"live": time.Now().Add(time.Hour), "gone": time.Now().Add(-time.Hour)} {
		if err := srv.CreatePersonalToken(ctx, &serverstore.PersonalToken{Username: "pia", Name: name, TokenHash: auth.TokenHash("pamt_" + name), ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	r := api.NewResolver("", nil).Over(srv, srv)
	if p, err := r.Resolve(ctx, "pamt_live"); err != nil || p.Name != "pia" || !p.Can(auth.CapApprove) || p.PersonalToken == 0 {
		t.Fatalf("a personal token here: %+v %v", p, err)
	}
	if p, err := r.Resolve(ctx, "pamt_gone"); err == nil {
		t.Fatalf("an expired personal token resolved: %+v", p)
	}
}
