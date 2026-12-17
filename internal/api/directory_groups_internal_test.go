package api

import (
	"testing"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestNoAgentAsksForADirectoryGroup holds PAMv2's Phase 33 to its decision
// for agents: an agent holds no directory account, so whatever capability a
// principal of the agent role were given, a request for a group is refused
// to it, as to the bootstrap and emergency keys, which are nobody's.
func TestNoAgentAsksForADirectoryGroup(t *testing.T) {
	cases := []struct {
		p    *auth.Principal
		want bool
	}{
		{&auth.Principal{Name: "alice", Role: auth.RoleUser}, true},
		{&auth.Principal{Name: "alice", Role: auth.RoleAdmin, Roles: []auth.Role{auth.RoleAdmin, auth.RoleUser}}, true},
		{&auth.Principal{Name: "deploy-bot", Role: auth.RoleAgent, Caps: auth.CapSet{auth.CapConnect: true}}, false},
		{&auth.Principal{Name: "bootstrap-admin", Role: auth.RoleAdmin, Bootstrap: true}, false},
		{&auth.Principal{Name: "break-glass", Role: auth.RoleAdmin, BreakGlass: true}, false},
		{&auth.Principal{Role: auth.RoleUser}, false},
		{nil, false},
	}
	for _, c := range cases {
		if got := personForGroups(c.p); got != c.want {
			t.Errorf("personForGroups(%+v) = %v, want %v", c.p, got, c.want)
		}
	}
}

// TestAGroupRequestIsWrittenAsAGroup: the trail and the alerts name a
// request for a group by its group, and its membership ends for the reason
// the request says.
func TestAGroupRequestIsWrittenAsAGroup(t *testing.T) {
	ar := &store.AccessRequest{ID: 7, DirectoryGroup: "tier0-admins"}
	if requestSubject(ar) != "group:tier0-admins" || requestSubject(&store.AccessRequest{TargetID: 3}) != "target:3" {
		t.Fatalf("subjects: %q", requestSubject(ar))
	}
	for _, c := range []struct {
		ar   store.AccessRequest
		want string
	}{
		{store.AccessRequest{Status: "approved"}, "window-ended"},
		{store.AccessRequest{Status: "cancelled"}, "cancelled"},
		{store.AccessRequest{Status: "approved", GroupEndReason: "locked"}, "locked"},
		{store.AccessRequest{Status: "denied"}, "denied"},
	} {
		if got := groupEndReason(&c.ar); got != c.want {
			t.Errorf("groupEndReason(%+v) = %q, want %q", c.ar, got, c.want)
		}
	}
}
