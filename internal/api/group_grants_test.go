package api_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// directoryWithGroups is a directory whose people sign in with a password, are
// in the groups it holds now, and reports both to reconciliation.
type directoryWithGroups struct {
	mu     sync.Mutex
	groups map[string][]string
}

func (d *directoryWithGroups) set(user string, groups ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.groups[user] = groups
}

func (d *directoryWithGroups) Authenticate(_ context.Context, user, password string) (*auth.Principal, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if password != "pw" {
		return nil, auth.ErrUnauthorized
	}
	return &auth.Principal{Name: user, Role: auth.RoleUser, Groups: auth.CanonicalGroups(d.groups[user])}, nil
}

func (d *directoryWithGroups) UserStatus(_ context.Context, user string) (bool, bool, error) {
	return true, true, nil
}

func (d *directoryWithGroups) UserGroups(_ context.Context, user string) ([]string, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return auth.CanonicalGroups(d.groups[user]), true, nil
}

// TestAGroupGrantFollowsTheDirectory is PAMv2's Phase 16: a grant names a
// group, in any capitals, and is kept in its one spelling. A person of the
// directory who is in the group when they sign in reaches its target, with no
// grant written for them, and the reach is traced to the group; leaving the
// group at the directory ends it, at reconciliation for the sign-in that still
// asserts it, and at the next sign-in for good. A person in no such group, and
// an agent, reach nothing by it.
func TestAGroupGrantFollowsTheDirectory(t *testing.T) {
	dir := &directoryWithGroups{groups: map[string][]string{}}
	srv, st := newTestServerOpts(t, dir, api.Options{Directory: dir})
	ctx := context.Background()
	tg := &store.Target{Name: "db-01", Host: "10.0.0.5", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	other := &store.Target{Name: "web-01", Host: "10.0.0.6", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, other); err != nil {
		t.Fatal(err)
	}
	// web-01 is gated for everyone by a grant to someone else, so only a
	// grant reaches it; db-01 by the group's.
	if err := st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: other.ID, SubjectType: "user", Subject: "zed"}); err != nil {
		t.Fatal(err)
	}
	code, body := do(t, srv, http.MethodPost, "/api/targets/"+itoa(tg.ID)+"/grants", testAPIKey,
		map[string]any{"subject_type": "group", "subject": "CN=DBAs,OU=Groups,DC=corp"})
	if code != http.StatusCreated || jsonMap(t, body)["subject"] != "cn=dbas,ou=groups,dc=corp" {
		t.Fatalf("a grant to a group: %d %s", code, body)
	}
	for _, bad := range []string{"", " padded ", "with:colon", strings.Repeat("g", 513)} {
		if code, _ := do(t, srv, http.MethodPost, "/api/targets/"+itoa(tg.ID)+"/grants", testAPIKey,
			map[string]any{"subject_type": "group", "subject": bad}); code != http.StatusUnprocessableEntity {
			t.Fatalf("a group named %q: %d", bad, code)
		}
	}
	signIn := func(user string) string {
		t.Helper()
		code, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": user, "password": "pw"})
		if code != http.StatusOK && code != http.StatusCreated {
			t.Fatalf("%s signs in: %d %s", user, code, body)
		}
		return jsonMap(t, body)["token"].(string)
	}
	reaches := func(name string) []map[string]any {
		t.Helper()
		code, body := do(t, srv, http.MethodGet, "/api/access/ranking?limit=500", testAPIKey, nil)
		if code != http.StatusOK {
			t.Fatalf("ranking: %d %s", code, body)
		}
		for _, x := range jsonMap(t, body)["subjects"].([]any) {
			m := x.(map[string]any)
			if m["kind"] == "person" && m["name"] == name {
				var out []map[string]any
				for _, r := range m["reaches"].([]any) {
					out = append(out, r.(map[string]any))
				}
				return out
			}
		}
		return nil
	}

	// Dana joins the group at the directory and signs in.
	dir.set("dana", "CN=DBAs,OU=Groups,DC=corp", "CN=Everyone,DC=corp")
	signIn("dana")
	sessions, _ := st.ListSessions(ctx)
	if len(sessions) != 1 || strings.Join(sessions[0].Groups, ",") != "cn=dbas,ou=groups,dc=corp,cn=everyone,dc=corp" {
		t.Fatalf("the sign-in's groups are not kept in one spelling: %+v", sessions)
	}
	got := reaches("dana")
	if len(got) != 1 || got[0]["target"] != "db-01" || got[0]["subject_type"] != "group" || got[0]["subject"] != "cn=dbas,ou=groups,dc=corp" {
		t.Fatalf("dana reaches %v, want db-01 through the group", got)
	}
	// Erin is in another group: the grant reaches her not.
	dir.set("erin", "CN=Sales,DC=corp")
	signIn("erin")
	if got := reaches("erin"); len(got) != 0 {
		t.Fatalf("erin, in no such group, reaches %v", got)
	}

	// Dana leaves the group. Her live sign-in still asserts it until
	// reconciliation, which ends it on record.
	dir.set("dana", "CN=Everyone,DC=corp")
	code, body = do(t, srv, http.MethodPost, "/api/identity/reconcile", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("reconcile: %d %s", code, body)
	}
	if got := reaches("dana"); len(got) != 0 {
		t.Fatalf("after leaving the group and reconciliation dana reaches %v", got)
	}
	evs, _ := st.ListAudit(ctx, 200)
	found := false
	for _, ev := range evs {
		if ev.Action == "session.revoked" && strings.Contains(ev.Detail, "user:dana reason:directory-groups-changed") && strings.Contains(ev.Detail, "cn=dbas,ou=groups,dc=corp") {
			found = true
		}
	}
	if !found {
		t.Fatal("the revocation for a group left is not on record")
	}
	if sessions, _ := st.ListSessions(ctx); len(sessions) != 1 || sessions[0].Username != "erin" {
		t.Fatalf("reconciliation revoked more than dana's sign-in: %+v", sessions)
	}
	// Her next sign-in carries the groups she is in now.
	signIn("dana")
	if got := reaches("dana"); len(got) != 0 {
		t.Fatalf("signed in again outside the group dana reaches %v", got)
	}
	// An agent is in no group, whatever its name.
	if got := auth.SubjectMatches(&auth.Principal{Name: "cn=dbas,ou=groups,dc=corp", Role: auth.RoleAgent, Groups: []string{"cn=dbas,ou=groups,dc=corp"}}, store.GrantSubjectGroup, "cn=dbas,ou=groups,dc=corp"); got {
		t.Fatal("a grant to a group matched an agent")
	}
}

// TestATokenCarriesItsOwnersSignInGroups (fixed in v0.3.1): a personal token
// proves who its owner is without a sign-in to assert their directory groups,
// so it carried only their row's, and a rule naming a directory group did
// not hold for it: a deny could be escaped by making a token. Each full
// sign-in now records the groups it asserted on the row, the token carries
// them, and reconciliation replaces them with what the directory reports.
func TestATokenCarriesItsOwnersSignInGroups(t *testing.T) {
	dir := &directoryWithGroups{groups: map[string][]string{}}
	srv, st := newTestServerOpts(t, dir, api.Options{Directory: dir})
	ctx := context.Background()
	if code, d := do(t, srv, http.MethodPost, "/api/profiles", testAPIKey, map[string]any{"name": "revealer", "capabilities": []string{"reveal_secret", "read_inventory"}}); code != http.StatusCreated {
		t.Fatalf("profile: %d %s", code, d)
	}
	if err := st.CreateUser(ctx, &store.User{Username: "dana", Role: "revealer", TokenHash: "unused-dana", Active: true}); err != nil {
		t.Fatal(err)
	}
	code, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "db-01", "host": "10.0.0.5", "port": 22, "os_type": "linux", "protocol": "ssh"})
	if code != http.StatusCreated {
		t.Fatalf("target: %d %s", code, td)
	}
	tid := int64(jsonMap(t, td)["id"].(float64))
	_, cd := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "root", "secret": "pw"})
	cid := int64(jsonMap(t, cd)["id"].(float64))
	if code, d := do(t, srv, http.MethodPost, "/api/targets/"+itoa(tid)+"/grants", testAPIKey, map[string]any{"subject_type": "group", "subject": "CN=DBAs,DC=corp"}); code != http.StatusCreated {
		t.Fatalf("group grant: %d %s", code, d)
	}

	dir.set("dana", "CN=DBAs,DC=corp")
	code, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "dana", "password": "pw"})
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("dana signs in: %d %s", code, body)
	}
	session := jsonMap(t, body)["token"].(string)
	rows, _ := st.ListUsersNamed(ctx, "dana")
	if len(rows) != 1 || strings.Join(rows[0].SignInGroups, ",") != "cn=dbas,dc=corp" {
		t.Fatalf("the sign-in's groups are not on the row: %+v", rows)
	}
	code, made := do(t, srv, http.MethodPost, "/api/me/tokens", session, map[string]any{"name": "laptop", "expires_in_days": 30})
	if code != http.StatusCreated {
		t.Fatalf("dana's token: %d %s", code, made)
	}
	personal := jsonMap(t, made)["token"].(string)
	reveal := func() int {
		code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", cid), personal, nil)
		return code
	}
	if code := reveal(); code != http.StatusOK {
		t.Fatalf("the token of a person in the group: %d, want 200", code)
	}

	// The directory takes the group away; reconciliation carries it to the
	// row, and the token stops reaching what the group did.
	dir.set("dana", "CN=Everyone,DC=corp")
	if code, d := do(t, srv, http.MethodPost, "/api/identity/reconcile", testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("reconcile: %d %s", code, d)
	}
	if code := reveal(); code != http.StatusForbidden {
		t.Fatalf("the token after the directory took the group: %d, want 403", code)
	}
}
