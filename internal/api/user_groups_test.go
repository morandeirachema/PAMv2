package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
)

// groupsFixture is a server with one target reached only through a grant to
// the group "dbas", a credential on it, and dana, who may reveal what she
// reaches and reaches nothing yet.
type groupsFixture struct {
	t       *testing.T
	srv     *httptest.Server
	st      store.Store
	dir     *directoryWithGroups
	reg     *session.Registry
	do      func(method, path, key string, body any) (int, []byte)
	target  int64
	cred    int64
	dana    int64
	danaTok string
}

func newGroupsFixture(t *testing.T, opts api.Options) *groupsFixture {
	t.Helper()
	dir := &directoryWithGroups{groups: map[string][]string{}}
	reg := session.NewRegistry()
	opts.Directory, opts.Sessions = dir, reg
	srv, st := newTestServerOpts(t, dir, opts)
	f := &groupsFixture{t: t, srv: srv, st: st, dir: dir, reg: reg}
	f.do = func(method, path, key string, body any) (int, []byte) {
		t.Helper()
		return do(t, srv, method, path, key, body)
	}
	if code, d := f.do(http.MethodPost, "/api/profiles", testAPIKey, map[string]any{"name": "revealer", "capabilities": []string{"reveal_secret", "read_inventory", "connect"}}); code != http.StatusCreated {
		t.Fatalf("profile: %d %s", code, d)
	}
	code, td := f.do(http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "db-01", "host": "10.0.0.5", "port": 22, "os_type": "linux", "protocol": "ssh"})
	if code != http.StatusCreated {
		t.Fatalf("target: %d %s", code, td)
	}
	f.target = int64(jsonMap(t, td)["id"].(float64))
	_, cd := f.do(http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": f.target, "username": "root", "secret": "pw"})
	f.cred = int64(jsonMap(t, cd)["id"].(float64))
	if code, d := f.do(http.MethodPost, "/api/targets/"+itoa(f.target)+"/grants", testAPIKey, map[string]any{"subject_type": "group", "subject": "DBAs"}); code != http.StatusCreated {
		t.Fatalf("group grant: %d %s", code, d)
	}
	code, ud := f.do(http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "dana", "role": "revealer"})
	if code != http.StatusCreated {
		t.Fatalf("dana: %d %s", code, ud)
	}
	f.dana, f.danaTok = int64(jsonMap(t, ud)["id"].(float64)), jsonMap(t, ud)["token"].(string)
	return f
}

// reveal is the status of a reveal of the fixture's credential with key.
func (f *groupsFixture) reveal(key string) int {
	f.t.Helper()
	code, _ := f.do(http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", f.cred), key, nil)
	return code
}

// setGroups puts groups on dana's row as the bootstrap administrator.
func (f *groupsFixture) setGroups(groups ...string) {
	f.t.Helper()
	if groups == nil {
		groups = []string{}
	}
	code, d := f.do(http.MethodPut, "/api/users/"+itoa(f.dana)+"/groups", testAPIKey, map[string]any{"groups": groups})
	if code != http.StatusOK {
		f.t.Fatalf("setting dana's groups to %v: %d %s", groups, code, d)
	}
}

func (f *groupsFixture) rowGroups(id int64) []string {
	f.t.Helper()
	u, err := f.st.GetUser(context.Background(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	return u.Groups
}

// TestAnAdministratorChangesARowsGroups is PAMv2's Phase 23 for the
// administrator: a row's groups, written once until now, are changed through
// the API, in the one spelling, and every change is on record with who made
// it and what it was. A person put in a group reaches its target with the
// token they already hold and no grant written for them, and loses it at
// their next request when taken out.
func TestAnAdministratorChangesARowsGroups(t *testing.T) {
	f := newGroupsFixture(t, api.Options{})
	if code := f.reveal(f.danaTok); code != http.StatusForbidden {
		t.Fatalf("dana, in no group: %d, want 403", code)
	}
	f.setGroups("DBAs", "dbas", "Night Shift")
	if got := f.rowGroups(f.dana); !slices.Equal(got, []string{"dbas", "night shift"}) {
		t.Fatalf("the row's groups, in one spelling each and once: %v", got)
	}
	if code := f.reveal(f.danaTok); code != http.StatusOK {
		t.Fatalf("dana, put in the group, with the token she held: %d, want 200", code)
	}
	wantAudit(t, f.st, "user.groups_changed", "user:dana", `added:"dbas;night shift"`, `groups:"dbas;night shift"`)

	// The same list again changes nothing and records nothing.
	before, _ := f.st.ListAudit(context.Background(), 500)
	f.setGroups("dbas", "night shift")
	if after, _ := f.st.ListAudit(context.Background(), 500); len(after) != len(before) {
		t.Fatalf("a change that changed nothing wrote %d rows", len(after)-len(before))
	}

	f.setGroups("night shift")
	if code := f.reveal(f.danaTok); code != http.StatusForbidden {
		t.Fatalf("dana, taken out of the group, at her next request: %d, want 403", code)
	}
	wantAudit(t, f.st, "user.groups_changed", "user:dana", `removed:"dbas"`, `groups:"night shift"`)
	f.setGroups()
	if got := f.rowGroups(f.dana); len(got) != 0 {
		t.Fatalf("after [] the row holds %v", got)
	}

	// What is refused, and that a refusal changes nothing.
	f.setGroups("dbas")
	for name, body := range map[string]any{
		"no list":             map[string]any{},
		"a role's name":       map[string]any{"groups": []string{"Admin"}},
		"the agent role":      map[string]any{"groups": []string{"agent"}},
		"a profile's name":    map[string]any{"groups": []string{"Revealer"}},
		"a colon":             map[string]any{"groups": []string{"a:b"}},
		"a padded name":       map[string]any{"groups": []string{" dbas "}},
		"an empty name":       map[string]any{"groups": []string{""}},
		"a name past the cap": map[string]any{"groups": []string{string(make([]byte, 600))}},
	} {
		if code, d := f.do(http.MethodPut, "/api/users/"+itoa(f.dana)+"/groups", testAPIKey, body); code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: %d %s, want 422", name, code, d)
		}
	}
	if got := f.rowGroups(f.dana); !slices.Equal(got, []string{"dbas"}) {
		t.Fatalf("refused changes left the row with %v", got)
	}
	if code, _ := f.do(http.MethodPut, "/api/users/999999/groups", testAPIKey, map[string]any{"groups": []string{"dbas"}}); code != http.StatusNotFound {
		t.Fatalf("nobody's groups: %d, want 404", code)
	}
	if code, _ := f.do(http.MethodPut, "/api/users/"+itoa(f.dana)+"/groups", f.danaTok, map[string]any{"groups": []string{"dbas"}}); code != http.StatusForbidden {
		t.Fatalf("dana changing her own groups: %d, want 403", code)
	}

	// A group is of people: a row in the non-human role holds none.
	bot := &store.User{Username: "bot", Role: "agent", TokenHash: "bot-token"}
	if err := f.st.CreateUser(context.Background(), bot); err != nil {
		t.Fatal(err)
	}
	if code, d := f.do(http.MethodPut, "/api/users/"+itoa(bot.ID)+"/groups", testAPIKey, map[string]any{"groups": []string{"dbas"}}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a group given to an agent's row: %d %s, want 422", code, d)
	}
}

// TestLeavingAGroupEndsWhatTheSignInAsserted: a person's groups are their
// row's and their sign-in's. When an administrator takes a group from the
// row, it leaves what the last sign-in asserted and the sign-ins still open,
// so the group ends at the next request and not at the next sign-in; when the
// person signs in again, the provider's word counts again.
func TestLeavingAGroupEndsWhatTheSignInAsserted(t *testing.T) {
	f := newGroupsFixture(t, api.Options{})
	f.dir.set("dana", "DBAs", "Staff")
	f.setGroups("dbas")
	signIn := func() string {
		t.Helper()
		code, body := f.do(http.MethodPost, "/api/login", "", map[string]any{"username": "dana", "password": "pw"})
		if code != http.StatusOK && code != http.StatusCreated {
			t.Fatalf("dana signs in: %d %s", code, body)
		}
		return jsonMap(t, body)["token"].(string)
	}
	login := signIn()
	sessions, _ := f.st.ListSessions(context.Background())
	if len(sessions) != 1 || !slices.Equal(sessions[0].Groups, []string{"dbas", "staff"}) {
		t.Fatalf("the sign-in's groups: %+v", sessions)
	}
	f.setGroups()
	u, _ := f.st.GetUser(context.Background(), f.dana)
	if len(u.Groups) != 0 || !slices.Equal(u.SignInGroups, []string{"staff"}) {
		t.Fatalf("the row after the group left: groups %v, sign-in groups %v", u.Groups, u.SignInGroups)
	}
	sessions, _ = f.st.ListSessions(context.Background())
	if len(sessions) != 1 || !slices.Equal(sessions[0].Groups, []string{"staff"}) {
		t.Fatalf("the open sign-in after the group left: %+v", sessions)
	}
	if code := f.reveal(f.danaTok); code != http.StatusForbidden {
		t.Fatalf("dana's token after the group left: %d, want 403", code)
	}
	// The open sign-in is still hers, and still a sign-in.
	if code, d := f.do(http.MethodGet, "/api/me", login, nil); code != http.StatusOK {
		t.Fatalf("the open sign-in: %d %s", code, d)
	}
	// Signing in again, the directory still says she is in it.
	signIn()
	if u, _ := f.st.GetUser(context.Background(), f.dana); !slices.Equal(u.SignInGroups, []string{"dbas", "staff"}) {
		t.Fatalf("a new sign-in's groups: %v", u.SignInGroups)
	}
	if code := f.reveal(f.danaTok); code != http.StatusOK {
		t.Fatalf("after a new sign-in that asserts the group: %d, want 200", code)
	}
}

// TestADelegateGivesOnlyGroupsTheyHold: whoever holds manage_users without
// being an administrator changes only the groups they are in themselves, as
// when a person is created, and a refusal is on record.
func TestADelegateGivesOnlyGroupsTheyHold(t *testing.T) {
	f := newGroupsFixture(t, api.Options{})
	if code, d := f.do(http.MethodPost, "/api/profiles", testAPIKey, map[string]any{"name": "helpdesk", "capabilities": []string{"manage_users", "read_inventory", "reveal_secret", "connect"}}); code != http.StatusCreated {
		t.Fatalf("profile: %d %s", code, d)
	}
	code, hd := f.do(http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "hal", "role": "helpdesk"})
	if code != http.StatusCreated {
		t.Fatalf("hal: %d %s", code, hd)
	}
	hal, halTok := int64(jsonMap(t, hd)["id"].(float64)), jsonMap(t, hd)["token"].(string)
	put := func(key string, groups ...string) int {
		t.Helper()
		if groups == nil {
			groups = []string{}
		}
		code, _ := f.do(http.MethodPut, "/api/users/"+itoa(f.dana)+"/groups", key, map[string]any{"groups": groups})
		return code
	}
	if code := put(halTok, "dbas"); code != http.StatusForbidden {
		t.Fatalf("a delegate giving a group they are not in: %d, want 403", code)
	}
	wantAudit(t, f.st, "authz.denied", "user:dana", "reason:group-not-held", `group:"dbas"`)
	if got := f.rowGroups(f.dana); len(got) != 0 {
		t.Fatalf("the refused change left %v", got)
	}
	// Nor may they take one away.
	f.setGroups("dbas")
	if code := put(halTok); code != http.StatusForbidden {
		t.Fatalf("a delegate taking a group they are not in: %d, want 403", code)
	}
	// In the group themselves, they may give it and take it.
	if code, d := f.do(http.MethodPut, "/api/users/"+itoa(hal)+"/groups", testAPIKey, map[string]any{"groups": []string{"dbas"}}); code != http.StatusOK {
		t.Fatalf("hal's groups: %d %s", code, d)
	}
	if code := put(halTok); code != http.StatusOK {
		t.Fatalf("a delegate taking a group they hold: %d, want 200", code)
	}
	if code := put(halTok, "dbas"); code != http.StatusOK {
		t.Fatalf("a delegate giving a group they hold: %d, want 200", code)
	}
	// Never their own row (the review of 2026-12-16): a group the directory
	// asserts at sign-in only, written onto it, would outlive the directory.
	if code, _ := f.do(http.MethodPut, "/api/users/"+itoa(hal)+"/groups", halTok, map[string]any{"groups": []string{"dbas", "ops"}}); code != http.StatusForbidden {
		t.Fatalf("a delegate changing their own groups: %d, want 403", code)
	}
	wantAudit(t, f.st, "authz.denied", "user:hal", "reason:own-groups")
	// And only to someone they could have made: an administrator's row is
	// not theirs to change.
	code, ad := f.do(http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "root-admin", "role": "admin"})
	if code != http.StatusCreated {
		t.Fatalf("an administrator: %d %s", code, ad)
	}
	if code, _ := f.do(http.MethodPut, "/api/users/"+itoa(int64(jsonMap(t, ad)["id"].(float64)))+"/groups", halTok, map[string]any{"groups": []string{"dbas"}}); code != http.StatusForbidden {
		t.Fatalf("a delegate changing an administrator's groups: %d, want 403", code)
	}
}

// TestASessionOpenWhenAGroupIsLeft is the decision Phase 23 makes for a
// session already open: one through a target the person no longer reaches is
// ended, one through a target they still reach by something else stays, and
// the cut is on record. It holds whichever way a change to their groups cuts:
// a deny rule that names a group they join ends a session too.
func TestASessionOpenWhenAGroupIsLeft(t *testing.T) {
	f := newGroupsFixture(t, api.Options{})
	ctx := context.Background()
	own := &store.Target{Name: "web-01", Host: "10.0.0.6", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := f.st.CreateTarget(ctx, own); err != nil {
		t.Fatal(err)
	}
	if err := f.st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: own.ID, SubjectType: "user", Subject: "dana"}); err != nil {
		t.Fatal(err)
	}
	f.setGroups("dbas")
	var dbCut, webCut, othersCut atomic.Int32
	open := func(actor, target string, cut *atomic.Int32) {
		f.reg.Register(session.Info{Actor: actor, Target: target, Protocol: "ssh", Started: time.Now()}, func() { cut.Add(1) })
	}
	open("dana", "db-01", &dbCut)
	open("dana", "web-01", &webCut)
	open("erin", "db-01", &othersCut)

	f.setGroups()
	if dbCut.Load() != 1 {
		t.Fatalf("the session through the target the group gave was ended %d times, want once", dbCut.Load())
	}
	if webCut.Load() != 0 || othersCut.Load() != 0 {
		t.Fatalf("ended beside it: dana's own target %d, another person's %d", webCut.Load(), othersCut.Load())
	}
	wantAudit(t, f.st, "session.killed", "user:dana", "targets:1", "killed_here:1", "reason:groups-changed")

	// Joining a group a deny rule names ends what the rule closes.
	if code, d := f.do(http.MethodPut, "/api/targets/"+itoa(own.ID), testAPIKey, map[string]any{"name": "web-01", "host": "10.0.0.6", "port": 22, "os_type": "linux", "protocol": "ssh", "labels": map[string]string{"env": "prod"}}); code != http.StatusOK {
		t.Fatalf("labelling web-01: %d %s", code, d)
	}
	if err := f.st.CreateLabelRule(ctx, &store.LabelRule{Selector: "env=prod", SubjectType: store.GrantSubjectGroup, Subject: "contractors", Effect: store.GrantDeny}); err != nil {
		t.Fatal(err)
	}
	f.setGroups("contractors")
	if webCut.Load() != 1 {
		t.Fatalf("the session through a target a deny rule now closes was ended %d times, want once", webCut.Load())
	}
}
