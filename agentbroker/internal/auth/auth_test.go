package auth

import (
	"context"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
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
