package api_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/dirgroups"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// PAMv2's Phase 33 end to end, over memstore and a directory written here:
// a request for a group is filed, decided and carried into the directory by
// the worker, and out of it again at the window's end, on a cancel and when
// the person's access is cut; and what the directory holds is read back. The
// directory is a fake behind dirgroups.Directory because no directory runs
// beside a unit test; the LDAP it speaks is auth.LDAPGroups' own tests', and
// a real Samba domain controller is CI's (directory-groups.sh).

const (
	tier0GroupDN = "CN=Tier0 Admins,OU=PAM,DC=example,DC=com"
	dmzGroupDN   = "CN=DMZ Ops,OU=PAM,DC=example,DC=com"
)

const groupRules = `
groups:
  - name: tier0-admins
    dn: CN=Tier0 Admins,OU=PAM,DC=example,DC=com
    max_minutes: 120
  - name: dmz-ops
    dn: CN=DMZ Ops,OU=PAM,DC=example,DC=com
    approvers: user=dave
`

// fakeGroupDirectory is a directory of accounts and groups. Every change is
// checked against the trail first: the test fails if the directory is
// changed before the row that says so is written.
type fakeGroupDirectory struct {
	t        *testing.T
	st       store.Store
	mu       sync.Mutex
	accounts map[string]string   // name -> DN
	disabled map[string]bool     // name -> the account is disabled
	groups   map[string][]string // lower-cased DN -> members
	down     bool
	changes  []string
}

func (f *fakeGroupDirectory) Account(_ context.Context, username string) (dirgroups.Account, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return dirgroups.Account{}, false, errors.New("directory unreachable")
	}
	dn, ok := f.accounts[username]
	return dirgroups.Account{DN: dn, Disabled: f.disabled[username]}, ok, nil
}

// rename moves name's account to dn, as a directory does: every group it is
// in lists it by its new DN.
func (f *fakeGroupDirectory) rename(name, dn string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old := f.accounts[name]
	f.accounts[name] = dn
	for g, members := range f.groups {
		for i, m := range members {
			if dirgroups.SameDN(m, old) {
				f.groups[g][i] = dn
			}
		}
	}
}

func (f *fakeGroupDirectory) disable(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.disabled == nil {
		f.disabled = map[string]bool{}
	}
	f.disabled[name] = true
}

func (f *fakeGroupDirectory) IsMember(_ context.Context, groupDN, memberDN string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return false, errors.New("directory unreachable")
	}
	return slices.ContainsFunc(f.groups[strings.ToLower(groupDN)], func(m string) bool { return dirgroups.SameDN(m, memberDN) }), nil
}

func (f *fakeGroupDirectory) Members(_ context.Context, groupDN string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errors.New("directory unreachable")
	}
	return append([]string(nil), f.groups[strings.ToLower(groupDN)]...), nil
}

// recorded fails the test unless the trail already has a row of action
// naming member: the change it is about to make is on record before it.
func (f *fakeGroupDirectory) recorded(action, member string) {
	events, err := f.st.ListAudit(context.Background(), 0)
	if err != nil {
		f.t.Errorf("reading the trail: %v", err)
		return
	}
	for _, e := range events {
		if e.Action == action && strings.Contains(e.Detail, member) {
			return
		}
	}
	f.t.Errorf("the directory was changed (%s %s) before the trail said so", action, member)
}

func (f *fakeGroupDirectory) AddMember(_ context.Context, groupDN, memberDN string) error {
	f.recorded("directory.group_add", memberDN)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errors.New("directory unreachable")
	}
	f.changes = append(f.changes, "add "+memberDN)
	key := strings.ToLower(groupDN)
	if !slices.Contains(f.groups[key], memberDN) {
		f.groups[key] = append(f.groups[key], memberDN)
	}
	return nil
}

func (f *fakeGroupDirectory) RemoveMember(_ context.Context, groupDN, memberDN string) error {
	f.recorded("directory.group_remove", memberDN)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return errors.New("directory unreachable")
	}
	f.changes = append(f.changes, "remove "+memberDN)
	key := strings.ToLower(groupDN)
	f.groups[key] = slices.DeleteFunc(f.groups[key], func(m string) bool { return dirgroups.SameDN(m, memberDN) })
	return nil
}

// put places a member by hand, outside PAMv2; take removes one so.
func (f *fakeGroupDirectory) put(groupDN, member string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.groups[strings.ToLower(groupDN)] = append(f.groups[strings.ToLower(groupDN)], member)
}

func (f *fakeGroupDirectory) take(groupDN, member string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.ToLower(groupDN)
	f.groups[key] = slices.DeleteFunc(f.groups[key], func(m string) bool { return m == member })
}

func (f *fakeGroupDirectory) has(groupDN, member string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.groups[strings.ToLower(groupDN)], member)
}

func (f *fakeGroupDirectory) setDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

func (f *fakeGroupDirectory) changed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.changes...)
}

func dnOf(name string) string { return "CN=" + name + ",CN=Users,DC=example,DC=com" }

type groupHarness struct {
	t      *testing.T
	api    *api.Server
	srv    *httptest.Server
	st     *failAuditStore
	dir    *fakeGroupDirectory
	alerts captureAlerter
}

// newGroupHarness is a server that manages the two groups of groupRules over
// a fake directory holding an account for each name in people.
func newGroupHarness(t *testing.T, people ...string) *groupHarness {
	t.Helper()
	rules, err := dirgroups.Parse([]byte(groupRules))
	if err != nil {
		t.Fatal(err)
	}
	fs := &failAuditStore{Store: memstore.New()}
	dir := &fakeGroupDirectory{t: t, st: fs, accounts: map[string]string{},
		groups: map[string][]string{strings.ToLower(tier0GroupDN): nil, strings.ToLower(dmzGroupDN): nil}}
	for _, p := range people {
		dir.accounts[p] = dnOf(p)
	}
	masterKey, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	bg := sha256.Sum256([]byte(breakGlassKey))
	resolver, err := auth.NewResolver(fs, testAPIKey, hex.EncodeToString(bg[:]))
	if err != nil {
		t.Fatal(err)
	}
	resolver.WithProfiles(fs)
	alerts := captureAlerter{ch: make(chan alert.Event, 64)}
	h, err := api.New(fs, v, resolver, nil, api.Options{DirectoryGroups: rules, GroupDirectory: dir, Alerter: alerts})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &groupHarness{t: t, api: h, srv: srv, st: fs, dir: dir, alerts: alerts}
}

// file files a request for group as tok and returns its id (0 on a refusal)
// with the status.
func (g *groupHarness) file(tok, group string, extra map[string]any) (int64, int, []byte) {
	g.t.Helper()
	body := map[string]any{"directory_group": group, "reason": "change 42"}
	for k, v := range extra {
		body[k] = v
	}
	code, data := do(g.t, g.srv, http.MethodPost, "/api/access-requests", tok, body)
	if code != http.StatusCreated {
		return 0, code, data
	}
	m := jsonMap(g.t, data)
	return int64(m["id"].(float64)), code, data
}

func (g *groupHarness) decide(id int64, tok, decision string) (int, []byte) {
	g.t.Helper()
	return do(g.t, g.srv, http.MethodPost, "/api/access-requests/"+itoa(id)+"/"+decision, tok, map[string]any{"comment": "ok"})
}

func (g *groupHarness) request(id int64) *store.AccessRequest {
	g.t.Helper()
	ar, err := g.st.GetAccessRequest(context.Background(), id)
	if err != nil {
		g.t.Fatal(err)
	}
	return ar
}

func (g *groupHarness) pass(at time.Time) api.DirectoryGroupPass {
	return g.api.RunDirectoryGroupsOnce(context.Background(), at)
}

// alerted reports whether an alert of typ naming needle was raised, taking
// every alert raised so far.
func (g *groupHarness) alerted(typ, needle string) bool {
	for {
		select {
		case e := <-g.alerts.ch:
			if e.Type == typ && strings.Contains(e.Detail, needle) {
				return true
			}
		default:
			return false
		}
	}
}

func (g *groupHarness) countAudit(action string) int {
	g.t.Helper()
	events, err := g.st.ListAudit(context.Background(), 0)
	if err != nil {
		g.t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Action == action {
			n++
		}
	}
	return n
}

// approved files and approves alice's request for tier0-admins for the
// window and carries it into the directory.
func (g *groupHarness) approved(tok, approverTok string, minutes int) int64 {
	g.t.Helper()
	id, code, data := g.file(tok, "tier0-admins", map[string]any{"not_after": time.Now().Add(time.Duration(minutes) * time.Minute).UTC()})
	if code != http.StatusCreated {
		g.t.Fatalf("file: %d %s", code, data)
	}
	if code, data := g.decide(id, approverTok, "approve"); code != http.StatusOK {
		g.t.Fatalf("approve: %d %s", code, data)
	}
	return id
}

func TestADirectoryGroupIsHeldForItsWindowAndNotASecondAfter(t *testing.T) {
	g := newGroupHarness(t, "alice")
	alice := seedUser(t, g.srv, "alice", "user")
	carol := seedUser(t, g.srv, "carol", "approver")

	id, code, data := g.file(alice, "tier0-admins", map[string]any{"not_after": time.Now().Add(10 * time.Minute).UTC()})
	if code != http.StatusCreated {
		t.Fatalf("file: %d %s", code, data)
	}
	if m := jsonMap(t, data); m["directory_group"] != "tier0-admins" || m["target_id"].(float64) != 0 {
		t.Fatalf("the request as filed: %s", data)
	}
	wantAudit(t, g.st, "access.request", "request:"+itoa(id), "group:tier0-admins")
	if p := g.pass(time.Now()); p != (api.DirectoryGroupPass{}) || len(g.dir.changed()) != 0 {
		t.Fatalf("a pending request changed the directory: %+v %v", p, g.dir.changed())
	}
	// Four eyes, always.
	if code, _ := g.decide(id, alice, "approve"); code != http.StatusForbidden {
		t.Fatalf("the requester approved their own group: %d", code)
	}
	if code, data := g.decide(id, carol, "approve"); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, data)
	}
	if p := g.pass(time.Now()); p.Added != 1 || !g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatalf("the approved member is not in the group: %+v", p)
	}
	ar := g.request(id)
	if !ar.GroupHeld() || ar.GroupMemberDN != dnOf("alice") || ar.GroupDN != tier0GroupDN {
		t.Fatalf("after the add: %+v", ar)
	}
	wantAudit(t, g.st, "directory.group_add", "request:"+itoa(id), `user:"alice"`, "group:tier0-admins", dnOf("alice"))

	// Inside the window nothing happens; at its end, out.
	if p := g.pass(ar.ExpiresAt.Add(-time.Second)); p != (api.DirectoryGroupPass{}) {
		t.Fatalf("a pass inside the window did something: %+v", p)
	}
	if p := g.pass(ar.ExpiresAt); p.Removed != 1 || g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatalf("the member stayed past the window: %+v", p)
	}
	ar = g.request(id)
	if ar.GroupHeld() || ar.GroupEndReason != "window-ended" {
		t.Fatalf("after the window: %+v", ar)
	}
	wantAudit(t, g.st, "directory.group_remove", "request:"+itoa(id), "reason:window-ended")
	if p := g.pass(ar.ExpiresAt.Add(time.Hour)); p != (api.DirectoryGroupPass{}) {
		t.Fatalf("an ended membership did something: %+v", p)
	}
	if got := g.dir.changed(); !slices.Equal(got, []string{"add " + dnOf("alice"), "remove " + dnOf("alice")}) {
		t.Fatalf("the directory's changes: %v", got)
	}
	// With the window over, the person may ask again.
	if _, code, data := g.file(alice, "tier0-admins", nil); code != http.StatusCreated {
		t.Fatalf("a second request after the first ended: %d %s", code, data)
	}
}

func TestARevocationTakesTheMemberOutAtOnce(t *testing.T) {
	g := newGroupHarness(t, "alice")
	alice := seedUser(t, g.srv, "alice", "user")
	carol := seedUser(t, g.srv, "carol", "approver")
	id := g.approved(alice, carol, 60)
	g.pass(time.Now())
	if !g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatal("not added")
	}
	code, data := do(t, g.srv, http.MethodPost, "/api/access-requests/"+itoa(id)+"/cancel", carol, map[string]any{"comment": "incident over"})
	if code != http.StatusOK {
		t.Fatalf("cancel: %d %s", code, data)
	}
	wantAudit(t, g.st, "access.cancel", "request:"+itoa(id), "group:tier0-admins")
	if p := g.pass(time.Now()); p.Removed != 1 || g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatalf("a cancel left the member in: %+v", p)
	}
	if ar := g.request(id); ar.GroupEndReason != "cancelled" {
		t.Fatalf("end reason %q", ar.GroupEndReason)
	}
}

func TestAPersonWhoseAccessIsCutLeavesTheGroup(t *testing.T) {
	g := newGroupHarness(t, "alice", "bob", "erin")
	aliceID, alice := seedUserWithID(t, g.srv, "alice", "user")
	bobID, bob := seedUserWithID(t, g.srv, "bob", "user")
	erinID, erin := seedUserWithID(t, g.srv, "erin", "user")
	carol := seedUser(t, g.srv, "carol", "approver")

	a := g.approved(alice, carol, 60)
	b := g.approved(bob, carol, 60)
	// erin's window has not begun when she is locked: she is never added.
	start := time.Now().Add(5 * time.Minute).UTC()
	e, code, data := g.file(erin, "tier0-admins", map[string]any{"not_before": start, "not_after": start.Add(30 * time.Minute)})
	if code != http.StatusCreated {
		t.Fatalf("file: %d %s", code, data)
	}
	if code, data := g.decide(e, carol, "approve"); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, data)
	}
	if p := g.pass(time.Now()); p.Added != 2 {
		t.Fatalf("added %+v, want alice and bob", p)
	}

	if code, data := do(t, g.srv, http.MethodPost, "/api/users/"+itoa(aliceID)+"/lock", testAPIKey, map[string]any{"reason": "laptop stolen"}); code != http.StatusOK {
		t.Fatalf("lock: %d %s", code, data)
	}
	if code, data := do(t, g.srv, http.MethodDelete, "/api/users/"+itoa(bobID), testAPIKey, nil); code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", code, data)
	}
	if code, data := do(t, g.srv, http.MethodPost, "/api/users/"+itoa(erinID)+"/lock", testAPIKey, map[string]any{"reason": "left"}); code != http.StatusOK {
		t.Fatalf("lock: %d %s", code, data)
	}
	// alice and bob are taken out, and erin's request, never carried out, is
	// closed at once.
	if p := g.pass(time.Now()); p.Removed != 2 || p.Closed != 1 || g.dir.has(tier0GroupDN, dnOf("alice")) || g.dir.has(tier0GroupDN, dnOf("bob")) {
		t.Fatalf("a cut person stayed in the group: %+v", p)
	}
	if ar := g.request(a); ar.GroupEndReason != "locked" {
		t.Fatalf("alice's end: %q", ar.GroupEndReason)
	}
	if ar := g.request(b); ar.GroupEndReason != "user-deleted" {
		t.Fatalf("bob's end: %q", ar.GroupEndReason)
	}
	if p := g.pass(start.Add(time.Minute)); p != (api.DirectoryGroupPass{}) || g.dir.has(tier0GroupDN, dnOf("erin")) {
		t.Fatalf("a locked person was added when her window began: %+v", p)
	}
	wantAudit(t, g.st, "directory.group_add_refused", "request:"+itoa(e), "reason:locked")
	wantAudit(t, g.st, "directory.group_remove", "request:"+itoa(a), "reason:locked")
}

func TestWhatTheDirectoryHoldsIsReadBack(t *testing.T) {
	g := newGroupHarness(t, "alice", "bob")
	alice := seedUser(t, g.srv, "alice", "user")
	bob := seedUser(t, g.srv, "bob", "user")
	carol := seedUser(t, g.srv, "carol", "approver")
	a := g.approved(alice, carol, 60)
	b := g.approved(bob, carol, 60)
	g.pass(time.Now())
	eve := dnOf("eve")
	g.dir.put(tier0GroupDN, eve) // added by hand, outside PAMv2

	// Before any reading the checks did not run, and the report says so.
	code, data := do(t, g.srv, http.MethodGet, "/api/reports/hygiene", testAPIKey, nil)
	if code != http.StatusOK || strings.Contains(string(data), "directory_group_member_outside") {
		t.Fatalf("the report before a reading: %d %s", code, data)
	}
	code, data = do(t, g.srv, http.MethodPost, "/api/directory-groups/reconcile", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("reconcile: %d %s", code, data)
	}
	recs := g.api.ReconcileDirectoryGroupsOnce(context.Background(), time.Now())
	if len(recs) != 2 || recs[0].Group != "tier0-admins" || recs[0].Members != 3 || recs[0].Held != 2 || !slices.Equal(recs[0].Outside, []string{eve}) {
		t.Fatalf("tier0-admins' reading: %+v", recs)
	}
	if g.countAudit("directory.group_member_outside") != 1 {
		t.Fatalf("a member found outside was said %d times over two readings, want once", g.countAudit("directory.group_member_outside"))
	}
	wantAudit(t, g.st, "directory.group_member_outside", "group:tier0-admins", eve)
	if !g.alerted("directory.group_member_outside", eve) {
		t.Fatal("no alert for a member added outside PAMv2")
	}
	code, data = do(t, g.srv, http.MethodGet, "/api/reports/hygiene", testAPIKey, nil)
	if code != http.StatusOK || !strings.Contains(string(data), `"directory_group_member_outside"`) || !strings.Contains(string(data), eve+" in tier0-admins") {
		t.Fatalf("the report does not name the member found outside: %d %s", code, data)
	}
	code, data = do(t, g.srv, http.MethodGet, "/api/directory-groups/memberships?open=true", testAPIKey, nil)
	if code != http.StatusOK || !strings.Contains(string(data), eve) || len(jsonMap(t, data)["requests"].([]any)) != 2 {
		t.Fatalf("memberships: %d %s", code, data)
	}

	// One PAMv2 put there that the group no longer lists (taken out by hand,
	// or a reading behind a replica) is said, once, and stays held: a reading
	// is not a removal.
	g.dir.take(tier0GroupDN, dnOf("bob"))
	for range 2 {
		recs = g.api.ReconcileDirectoryGroupsOnce(context.Background(), time.Now())
	}
	if g.countAudit("directory.group_member_unseen") != 1 {
		t.Fatalf("an unseen member was said %d times, want once", g.countAudit("directory.group_member_unseen"))
	}
	wantAudit(t, g.st, "directory.group_member_unseen", "request:"+itoa(b), "held:true")
	if ar := g.request(b); !ar.GroupHeld() || !slices.Equal(recs[0].Unseen, []string{dnOf("bob")}) || recs[0].Held != 2 {
		t.Fatalf("bob's request after he was taken out by hand: %+v; reading %+v", ar, recs[0])
	}
	// At the window's end both go: alice taken out, bob's removal sent all
	// the same (it changes nothing) and his found gone.
	end := g.request(b).ExpiresAt // bob asked after alice: his window ends last
	if p := g.pass(end); p.Removed != 2 || g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatalf("at the window's end: %+v", p)
	}
	if ar := g.request(a); ar.GroupEndReason != "window-ended" {
		t.Fatalf("alice's end: %q", ar.GroupEndReason)
	}
	wantAudit(t, g.st, "directory.group_remove", "request:"+itoa(b), "seen:false")
	wantAudit(t, g.st, "directory.group_removed_outside", "request:"+itoa(b), "found:at-removal")
	if ar := g.request(b); ar.GroupHeld() || ar.GroupEndReason != "outside" {
		t.Fatalf("bob's request after the end: %+v", ar)
	}
	// A group the directory cannot read is a finding of its own.
	g.dir.setDown(true)
	g.api.ReconcileDirectoryGroupsOnce(context.Background(), time.Now())
	g.dir.setDown(false)
	code, data = do(t, g.srv, http.MethodGet, "/api/reports/hygiene", testAPIKey, nil)
	if code != http.StatusOK || !strings.Contains(string(data), `"directory_group_unread"`) {
		t.Fatalf("an unread group is not a finding: %s", data)
	}
	wantAudit(t, g.st, "directory.group_reconcile_failed", "group:tier0-admins")
}

func TestARequestForAGroupIsAPersonsOwn(t *testing.T) {
	g := newGroupHarness(t, "alice", "frank")
	alice := seedUser(t, g.srv, "alice", "user")
	zoe := seedUser(t, g.srv, "zoe", "user") // no account in the directory
	frank := seedUser(t, g.srv, "frank", "user")
	carol := seedUser(t, g.srv, "carol", "approver")
	dave := seedUser(t, g.srv, "dave", "user")
	tg := map[string]any{"name": "db-01", "host": "10.0.0.5", "port": 22, "os_type": "linux", "protocol": "ssh"}
	code, data := do(t, g.srv, http.MethodPost, "/api/targets", testAPIKey, tg)
	if code != http.StatusCreated {
		t.Fatalf("target: %d %s", code, data)
	}
	targetID := jsonMap(t, data)["id"].(float64)

	cases := []struct {
		name  string
		tok   string
		group string
		extra map[string]any
		want  int
	}{
		{"the bootstrap key is nobody's", testAPIKey, "tier0-admins", nil, http.StatusForbidden},
		{"a group not named", alice, "domain-admins", nil, http.StatusNotFound},
		{"a target and a group", alice, "tier0-admins", map[string]any{"target_id": targetID}, http.StatusUnprocessableEntity},
		{"single-use", alice, "tier0-admins", map[string]any{"one_time": true}, http.StatusUnprocessableEntity},
		{"recurring", alice, "tier0-admins", map[string]any{"recur_days": 7}, http.StatusUnprocessableEntity},
		{"longer than the rule's window", alice, "tier0-admins", map[string]any{"not_after": time.Now().Add(3 * time.Hour).UTC()}, http.StatusUnprocessableEntity},
		{"no account in the directory", zoe, "tier0-admins", nil, http.StatusUnprocessableEntity},
	}
	for _, c := range cases {
		if _, code, data := g.file(c.tok, c.group, c.extra); code != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, code, data, c.want)
		}
	}
	wantAudit(t, g.st, "authz.denied", "reason:directory-group-needs-a-person")
	if len(g.dir.changed()) != 0 {
		t.Fatalf("a refused request changed the directory: %v", g.dir.changed())
	}
	// One open request for a group at a time.
	if _, code, data := g.file(alice, "tier0-admins", nil); code != http.StatusCreated {
		t.Fatalf("file: %d %s", code, data)
	}
	if _, code, _ := g.file(alice, "tier0-admins", nil); code != http.StatusConflict {
		t.Fatalf("a second open request: %d, want 409", code)
	}
	// A directory that cannot be asked refuses the request.
	g.dir.setDown(true)
	if _, code, _ := g.file(frank, "tier0-admins", nil); code != http.StatusBadGateway {
		t.Fatalf("with the directory down: %d, want 502", code)
	}
	g.dir.setDown(false)

	// The group's rule names its approvers: dmz-ops is dave's to decide,
	// whatever role he holds, and not an approver's.
	id, code, data := g.file(frank, "dmz-ops", nil)
	if code != http.StatusCreated {
		t.Fatalf("file dmz-ops: %d %s", code, data)
	}
	if code, data := g.decide(id, carol, "approve"); code != http.StatusForbidden {
		t.Fatalf("an approver the rule does not name approved: %d %s", code, data)
	}
	if code, data := g.decide(id, dave, "approve"); code != http.StatusOK {
		t.Fatalf("the rule's approver: %d %s", code, data)
	}
	if p := g.pass(time.Now()); p.Added != 1 || !g.dir.has(dmzGroupDN, dnOf("frank")) {
		t.Fatalf("frank in dmz-ops: %+v", p)
	}
	// What a person may ask for is listed for them.
	code, data = do(t, g.srv, http.MethodGet, "/api/directory-groups", alice, nil)
	if code != http.StatusOK || !strings.Contains(string(data), `"tier0-admins"`) || !strings.Contains(string(data), `"user=dave"`) {
		t.Fatalf("the groups: %d %s", code, data)
	}
	// What PAMv2 holds is an auditor's to read, not anybody's.
	if code, _ := do(t, g.srv, http.MethodGet, "/api/directory-groups/memberships", alice, nil); code != http.StatusForbidden {
		t.Fatalf("a user read the memberships: %d", code)
	}
}

func TestADeploymentThatNamesNoGroupChangesNone(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{})
	alice := seedUser(t, srv, "alice", "user")
	code, data := do(t, srv, http.MethodPost, "/api/access-requests", alice, map[string]any{"directory_group": "tier0-admins"})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(data), "PAM_DIRECTORY_GROUPS_FILE") {
		t.Fatalf("a request for a group with none named: %d %s", code, data)
	}
	for _, path := range []string{"/api/directory-groups", "/api/directory-groups/memberships"} {
		if code, _ := do(t, srv, http.MethodGet, path, testAPIKey, nil); code != http.StatusNotFound {
			t.Fatalf("%s is served with no group named: %d", path, code)
		}
	}
}

func TestAChangeTheDirectoryOrTheTrailDidNotTakeIsTriedAgain(t *testing.T) {
	g := newGroupHarness(t, "alice")
	alice := seedUser(t, g.srv, "alice", "user")
	carol := seedUser(t, g.srv, "carol", "approver")
	id := g.approved(alice, carol, 60)

	now := time.Now()
	g.dir.setDown(true)
	if p := g.pass(now); p.Deferred != 1 {
		t.Fatalf("with the directory down: %+v", p)
	}
	if ar := g.request(id); ar.GroupAttempts != 1 || ar.GroupNextAttempt == nil || ar.GroupLastError == "" {
		t.Fatalf("the failure is not on the request: %+v", ar)
	}
	wantAudit(t, g.st, "directory.group_add_failed", "request:"+itoa(id), "attempts:1")
	if p := g.pass(now); p != (api.DirectoryGroupPass{}) {
		t.Fatalf("a deferred change was tried before its next attempt: %+v", p)
	}
	g.dir.setDown(false)

	// The trail cannot take the row: the directory is not changed.
	g.st.fail = true
	if p := g.pass(now.Add(time.Minute)); p.Deferred != 1 || g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatalf("a change the trail did not take was made: %+v", p)
	}
	g.st.fail = false
	if p := g.pass(now.Add(2 * time.Minute)); p.Added != 1 || !g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatalf("once both answer: %+v", p)
	}
	if ar := g.request(id); ar.GroupAttempts != 0 || ar.GroupLastError != "" {
		t.Fatalf("the failures stayed on a membership that was made: %+v", ar)
	}

	// A removal the directory does not take is an alert.
	end := g.request(id).ExpiresAt
	g.dir.setDown(true)
	if p := g.pass(end); p.Deferred != 1 {
		t.Fatalf("a failed removal: %+v", p)
	}
	if !g.alerted("directory.group_remove_failed", "request:"+itoa(id)) {
		t.Fatal("no alert when a member could not be taken out")
	}
	g.dir.setDown(false)
	if p := g.pass(end.Add(time.Minute)); p.Removed != 1 || g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatalf("the removal once the directory answers: %+v", p)
	}
}

func TestAnApprovalOfAGroupNoLongerManagedIsRefused(t *testing.T) {
	g := newGroupHarness(t, "alice")
	alice := seedUser(t, g.srv, "alice", "user")
	carol := seedUser(t, g.srv, "carol", "approver")
	id, code, data := g.file(alice, "tier0-admins", nil)
	if code != http.StatusCreated {
		t.Fatalf("file: %d %s", code, data)
	}
	// The same store under a server whose file no longer names the group.
	rules, err := dirgroups.Parse([]byte("groups:\n  - name: other\n    dn: CN=Other,DC=example,DC=com\n"))
	if err != nil {
		t.Fatal(err)
	}
	masterKey, _ := vault.GenerateMasterKey()
	v, _ := vault.New(masterKey)
	bg := sha256.Sum256([]byte(breakGlassKey))
	resolver, _ := auth.NewResolver(g.st, testAPIKey, hex.EncodeToString(bg[:]))
	h, err := api.New(g.st, v, resolver, nil, api.Options{DirectoryGroups: rules, GroupDirectory: g.dir})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	if code, data := do(t, srv, http.MethodPost, "/api/access-requests/"+itoa(id)+"/approve", carol, nil); code != http.StatusConflict {
		t.Fatalf("approving a group no longer managed: %d %s", code, data)
	}
	if code, data := do(t, srv, http.MethodPost, "/api/access-requests/"+itoa(id)+"/deny", carol, nil); code != http.StatusOK {
		t.Fatalf("denying it: %d %s", code, data)
	}
}

// --- the review of Phase 33 ---

// lostReply makes an addition and then answers with an error, as a directory
// whose reply was lost (a timeout after the server made the change) does.
type lostReply struct {
	*fakeGroupDirectory
	lose bool
}

func (l *lostReply) AddMember(ctx context.Context, g, m string) error {
	err := l.fakeGroupDirectory.AddMember(ctx, g, m)
	if l.lose {
		l.lose = false
		return errors.New("ldap: add member: timeout")
	}
	return err
}

// serverOver is a second server over the harness's store, with dir as its
// directory and opts besides.
func serverOver(t *testing.T, g *groupHarness, dir dirgroups.Directory, opts api.Options) (*api.Server, *httptest.Server) {
	t.Helper()
	rules, err := dirgroups.Parse([]byte(groupRules))
	if err != nil {
		t.Fatal(err)
	}
	mk, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(mk)
	if err != nil {
		t.Fatal(err)
	}
	bg := sha256.Sum256([]byte(breakGlassKey))
	resolver, err := auth.NewResolver(g.st, testAPIKey, hex.EncodeToString(bg[:]))
	if err != nil {
		t.Fatal(err)
	}
	opts.DirectoryGroups, opts.GroupDirectory = rules, dir
	h, err := api.New(g.st, v, resolver, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return h, srv
}

func TestAnAdditionWhoseReplyWasLostIsTakenOutWhenItsRequestEnds(t *testing.T) {
	g := newGroupHarness(t, "alice")
	aliceID, alice := seedUserWithID(t, g.srv, "alice", "user")
	carol := seedUser(t, g.srv, "carol", "approver")
	id := g.approved(alice, carol, 60)

	h, _ := serverOver(t, g, &lostReply{fakeGroupDirectory: g.dir, lose: true}, api.Options{})
	now := time.Now()
	if p := h.RunDirectoryGroupsOnce(context.Background(), now); p.Deferred != 1 || !g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatalf("an addition whose reply was lost: %+v, in the group %v", p, g.dir.has(tier0GroupDN, dnOf("alice")))
	}
	if ar := g.request(id); ar.GroupAddedAt != nil || ar.GroupMemberDN != dnOf("alice") || ar.GroupDN != tier0GroupDN {
		t.Fatalf("the attempt is not on the request: %+v", ar)
	}
	if code, data := do(t, g.srv, http.MethodPost, "/api/users/"+itoa(aliceID)+"/lock", testAPIKey, map[string]any{"reason": "laptop stolen"}); code != http.StatusOK {
		t.Fatalf("lock: %d %s", code, data)
	}
	if p := h.RunDirectoryGroupsOnce(context.Background(), now.Add(time.Minute)); p.Removed != 1 || g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatalf("a locked person whose addition was never confirmed stayed in the group: %+v", p)
	}
	if ar := g.request(id); ar.GroupEndReason != "locked" || ar.GroupRemovedAt == nil {
		t.Fatalf("the request after the removal: %+v", ar)
	}
	wantAudit(t, g.st, "directory.group_remove", "request:"+itoa(id), "reason:locked")

}

func TestALostAdditionTriedAgainInItsWindowIsConfirmed(t *testing.T) {
	g := newGroupHarness(t, "bob")
	bob := seedUser(t, g.srv, "bob", "user")
	carol := seedUser(t, g.srv, "carol", "approver")
	id := g.approved(bob, carol, 60)
	h, _ := serverOver(t, g, &lostReply{fakeGroupDirectory: g.dir, lose: true}, api.Options{})
	now := time.Now()
	h.RunDirectoryGroupsOnce(context.Background(), now)
	if p := h.RunDirectoryGroupsOnce(context.Background(), now.Add(time.Minute)); p.Added != 1 || !g.request(id).GroupHeld() {
		t.Fatalf("the retry of a lost addition: %+v", p)
	}
	wantAudit(t, g.st, "directory.group_add", "request:"+itoa(id), "already_member:true")
}

func TestAPersonCutOffAtAnyDoorLeavesTheGroup(t *testing.T) {
	g := newGroupHarness(t, "alice", "bob")
	h, srv := serverOver(t, g, g.dir, api.Options{ScimEnabled: true})
	aliceID, alice := seedUserWithID(t, srv, "alice", "user")
	bobID, bob := seedUserWithID(t, srv, "bob", "user")
	carol := seedUser(t, srv, "carol", "approver")
	file := func(tok string) int64 {
		code, data := do(t, srv, http.MethodPost, "/api/access-requests", tok, map[string]any{"directory_group": "tier0-admins", "reason": "x"})
		if code != http.StatusCreated {
			t.Fatalf("file: %d %s", code, data)
		}
		id := int64(jsonMap(t, data)["id"].(float64))
		if c, d := do(t, srv, http.MethodPost, "/api/access-requests/"+itoa(id)+"/approve", carol, map[string]any{"comment": "ok"}); c != http.StatusOK {
			t.Fatalf("approve: %d %s", c, d)
		}
		return id
	}
	a, b := file(alice), file(bob)
	if p := h.RunDirectoryGroupsOnce(context.Background(), time.Now()); p.Added != 2 {
		t.Fatalf("added: %+v", p)
	}
	if !g.request(a).GroupPersonRow {
		t.Fatal("a person with a row asked, and the request does not say so")
	}
	// SCIM's DELETE deactivates the row and tells no worker.
	scimTok := mintScimKey(t, srv, "idp")
	if st, d := scimDo(t, srv, http.MethodDelete, "/scim/v2/Users/"+itoa(aliceID), scimTok, nil); st != http.StatusNoContent {
		t.Fatalf("scim delete: %d %s", st, d)
	}
	// A door that deletes the row behind the API's back (the agent broker's
	// console deletes from the one table of people).
	if err := g.st.DeleteUser(context.Background(), bobID); err != nil {
		t.Fatal(err)
	}
	if p := h.RunDirectoryGroupsOnce(context.Background(), time.Now().Add(time.Second)); p.Removed != 2 ||
		g.dir.has(tier0GroupDN, dnOf("alice")) || g.dir.has(tier0GroupDN, dnOf("bob")) {
		t.Fatalf("a person cut off at a door that did not say so stayed in the group: %+v", p)
	}
	if ar := g.request(a); ar.GroupEndReason != "deactivated" {
		t.Fatalf("alice's end: %q", ar.GroupEndReason)
	}
	if ar := g.request(b); ar.GroupEndReason != "user-deleted" {
		t.Fatalf("bob's end: %q", ar.GroupEndReason)
	}
}

func TestAPersonWhoSignsInAtTheDirectoryAloneIsHeldUntilTheDirectoryDisablesThem(t *testing.T) {
	g := newGroupHarness(t, "dora")
	carol := seedUser(t, g.srv, "carol", "approver")
	// dora has no row among PAMv2's people: she signs in at the directory.
	tok := directoryPerson(t, g, "dora")
	id, code, data := g.file(tok, "tier0-admins", nil)
	if code != http.StatusCreated {
		t.Fatalf("file: %d %s", code, data)
	}
	if code, data := g.decide(id, carol, "approve"); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, data)
	}
	if p := g.pass(time.Now()); p.Added != 1 || g.request(id).GroupPersonRow {
		t.Fatalf("dora's addition: %+v row %v", p, g.request(id).GroupPersonRow)
	}
	// No row is no cut for her: she is still in after a pass.
	if p := g.pass(time.Now().Add(time.Second)); p != (api.DirectoryGroupPass{}) {
		t.Fatalf("a person with no row was taken for deleted: %+v", p)
	}
	// The directory disables her account: the next reading ends her
	// membership and the pass after it takes her out.
	g.dir.disable("dora")
	g.api.ReconcileDirectoryGroupsOnce(context.Background(), time.Now())
	if p := g.pass(time.Now().Add(2 * time.Second)); p.Removed != 1 || g.dir.has(tier0GroupDN, dnOf("dora")) {
		t.Fatalf("a disabled account stayed in the group: %+v", p)
	}
	if ar := g.request(id); ar.GroupEndReason != "directory-disabled" {
		t.Fatalf("dora's end: %q", ar.GroupEndReason)
	}
	// And a disabled account asks for nothing.
	if _, code, _ := g.file(tok, "dmz-ops", nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("a disabled account asked: %d, want 422", code)
	}
}

// directoryPerson signs name in as the directory would: a principal with no
// row among PAMv2's people, through a login session.
func directoryPerson(t *testing.T, g *groupHarness, name string) string {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	tok := hex.EncodeToString(raw)
	sess := &store.Session{TokenHash: auth.TokenHash(tok), Username: name, Role: string(auth.RoleUser),
		ExpiresAt: time.Now().Add(time.Hour)}
	if err := g.st.CreateSession(context.Background(), sess); err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestARenamedAccountIsTakenOutByItsNewName(t *testing.T) {
	g := newGroupHarness(t, "alice")
	alice := seedUser(t, g.srv, "alice", "user")
	carol := seedUser(t, g.srv, "carol", "approver")
	id := g.approved(alice, carol, 60)
	g.pass(time.Now())
	// The account is moved during the window: the directory rewrites the
	// group's member to the new DN.
	moved := "CN=alice,OU=Admins,DC=example,DC=com"
	g.dir.rename("alice", moved)
	recs := g.api.ReconcileDirectoryGroupsOnce(context.Background(), time.Now())
	if len(recs[0].Outside) != 0 || len(recs[0].Unseen) != 0 || recs[0].Held != 1 {
		t.Fatalf("a renamed account read back as %+v", recs[0])
	}
	end := g.request(id).ExpiresAt
	if p := g.pass(end); p.Removed != 1 || g.dir.has(tier0GroupDN, moved) {
		t.Fatalf("the renamed account stayed in the group: %+v", p)
	}
	if ar := g.request(id); ar.GroupEndReason != "window-ended" {
		t.Fatalf("end reason %q, want window-ended (it was not taken out outside PAMv2)", ar.GroupEndReason)
	}
	wantAudit(t, g.st, "directory.group_remove", "request:"+itoa(id), "now:", moved)
}

func TestARequesterMayEndTheirOwnGroupEarlyAndNoOneElses(t *testing.T) {
	g := newGroupHarness(t, "alice", "bob")
	alice := seedUser(t, g.srv, "alice", "user")
	bob := seedUser(t, g.srv, "bob", "user")
	carol := seedUser(t, g.srv, "carol", "approver")
	id := g.approved(alice, carol, 60)
	g.pass(time.Now())
	// Listed for her as hers.
	code, data := do(t, g.srv, http.MethodGet, "/api/directory-groups", alice, nil)
	if code != http.StatusOK || len(jsonMap(t, data)["mine"].([]any)) != 1 {
		t.Fatalf("alice's own requests: %d %s", code, data)
	}
	// Nobody else without the approve capability ends it.
	if code, _ := do(t, g.srv, http.MethodPost, "/api/access-requests/"+itoa(id)+"/cancel", bob, map[string]any{"comment": "x"}); code != http.StatusForbidden {
		t.Fatalf("another user ended alice's request: %d", code)
	}
	if code, data := do(t, g.srv, http.MethodPost, "/api/access-requests/"+itoa(id)+"/cancel", alice, nil); code != http.StatusOK {
		t.Fatalf("alice ending her own request: %d %s", code, data)
	}
	wantAudit(t, g.st, "access.cancel", "request:"+itoa(id), "by:self")
	if p := g.pass(time.Now()); p.Removed != 1 || g.dir.has(tier0GroupDN, dnOf("alice")) {
		t.Fatalf("alice is still in after ending her request: %+v", p)
	}
	// A request to connect to a target stays four eyes.
	tg := map[string]any{"name": "db-01", "host": "10.0.0.5", "port": 22, "os_type": "linux", "protocol": "ssh"}
	code, data = do(t, g.srv, http.MethodPost, "/api/targets", testAPIKey, tg)
	if code != http.StatusCreated {
		t.Fatalf("target: %d %s", code, data)
	}
	code, data = do(t, g.srv, http.MethodPost, "/api/access-requests", alice, map[string]any{"target_id": jsonMap(t, data)["id"], "reason": "x"})
	if code != http.StatusCreated {
		t.Fatalf("file: %d %s", code, data)
	}
	tid := int64(jsonMap(t, data)["id"].(float64))
	if code, data := g.decide(tid, carol, "approve"); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, data)
	}
	if code, _ := do(t, g.srv, http.MethodPost, "/api/access-requests/"+itoa(tid)+"/cancel", alice, map[string]any{"comment": "x"}); code != http.StatusForbidden {
		t.Fatalf("a requester cancelled their own target request: %d", code)
	}
}
