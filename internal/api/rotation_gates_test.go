package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
)

// What a rotation asks of whoever starts it: every target it changes a
// password at, each once, because the approval a target asks for may be good
// for one use.

// accounts is a set of hosts, each account with a password of its own.
type accounts struct {
	mu sync.Mutex
	pw map[string]string // "target/user" -> current password
}

func (a *accounts) Rotate(_ context.Context, t store.Target, user, old, newSecret string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pw[t.Name+"/"+user] != old {
		return fmt.Errorf("%w: %s/%s", rotate.ErrLoginRefused, t.Name, user)
	}
	a.pw[t.Name+"/"+user] = newSecret
	return nil
}

func (a *accounts) Verify(_ context.Context, t store.Target, user, secret string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pw[t.Name+"/"+user] != secret {
		return fmt.Errorf("%w: %s/%s", rotate.ErrLoginRefused, t.Name, user)
	}
	return nil
}

func (a *accounts) get(account string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pw[account]
}

func (a *accounts) set(account, pw string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pw[account] = pw
}

// gated is a server whose approvals are single-use, over the targets named.
type gated struct {
	*accounts
	t        *testing.T
	srv      *httptest.Server
	st       store.Store
	approver string
	target   map[string]int64
}

func newGated(t *testing.T, targets ...string) *gated {
	t.Helper()
	g := &gated{accounts: &accounts{pw: map[string]string{}}, t: t, target: map[string]int64{}}
	g.srv, g.st = newTestServerOpts(t, nil, api.Options{OneTimeAccess: true,
		Rotators: map[string]rotate.Rotator{"ssh": g.accounts}, Verifiers: map[string]rotate.Verifier{"ssh": g.accounts}})
	g.approver = seedUser(t, g.srv, "dana", "admin")
	for _, n := range targets {
		g.target[n] = g.make("/api/targets", map[string]any{"name": n, "host": "10.0.0.9", "port": 22, "os_type": "linux", "protocol": "ssh"})
	}
	return g
}

// make creates something and returns its id.
func (g *gated) make(path string, body map[string]any) int64 {
	g.t.Helper()
	code, data := do(g.t, g.srv, http.MethodPost, path, testAPIKey, body)
	if code != http.StatusCreated {
		g.t.Fatalf("%s: %d %s", path, code, data)
	}
	return int64(jsonMap(g.t, data)["id"].(float64))
}

// credential vaults an account's password, which its host has too.
func (g *gated) credential(target, user, pw string) int64 {
	g.t.Helper()
	g.set(target+"/"+user, pw)
	return g.make("/api/credentials", map[string]any{"target_id": g.target[target], "username": user, "secret": pw})
}

func (g *gated) group(creds ...int64) int64 {
	g.t.Helper()
	id := g.make("/api/credential-groups", map[string]any{"name": "cluster"})
	for _, c := range creds {
		if code, data := do(g.t, g.srv, http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/members", id), testAPIKey, map[string]any{"credential_id": c}); code != http.StatusNoContent {
			g.t.Fatalf("add member: %d %s", code, data)
		}
	}
	return id
}

// shared vaults one account, whose home is the first target given, and
// attaches it to every one of them.
func (g *gated) shared(pw string, targets ...string) (int64, map[string]int64) {
	g.t.Helper()
	a := g.make("/api/shared-accounts", map[string]any{"name": "svc", "username": "svc", "secret": pw, "home_target_id": g.target[targets[0]]})
	creds := map[string]int64{}
	for _, n := range targets {
		g.set(n+"/svc", pw)
		creds[n] = g.make(fmt.Sprintf("/api/shared-accounts/%d/targets", a), map[string]any{"target_id": g.target[n]})
	}
	return a, creds
}

// requireApproval is set once the inventory is made, so that making it asks
// for none.
func (g *gated) requireApproval(targets ...string) {
	g.t.Helper()
	for _, n := range targets {
		tg, err := g.st.GetTarget(context.Background(), g.target[n])
		if err != nil {
			g.t.Fatal(err)
		}
		tg.RequireApproval = true
		if err := g.st.UpdateTarget(context.Background(), tg); err != nil {
			g.t.Fatal(err)
		}
	}
}

// approve gives who one single-use approval for each target.
func (g *gated) approve(who string, targets ...string) {
	g.t.Helper()
	for _, n := range targets {
		approveOnce(g.t, g.srv, who, g.approver, g.target[n])
	}
}

func (g *gated) grant(user string, targets ...string) {
	g.t.Helper()
	for _, n := range targets {
		if code, data := do(g.t, g.srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", g.target[n]), testAPIKey, map[string]any{"subject_type": "user", "subject": user}); code >= 300 {
			g.t.Fatalf("grant: %d %s", code, data)
		}
	}
}

func (g *gated) post(who, format string, id int64) (int, string) {
	g.t.Helper()
	code, data := do(g.t, g.srv, http.MethodPost, fmt.Sprintf(format, id), who, nil)
	return code, string(data)
}

// spent is how many approvals have been used.
func (g *gated) spent() int {
	g.t.Helper()
	return len(auditRows(g.t, g.st, "access.consumed"))
}

// TestAGroupRotatesOnOneApprovalPerTarget: through any member or by its own
// route, a group asks each of its targets for one approval, a target that
// holds two of its accounts included (finding FV).
func TestAGroupRotatesOnOneApprovalPerTarget(t *testing.T) {
	g := newGated(t, "node-a", "node-b")
	creds := []int64{g.credential("node-a", "root", "old"), g.credential("node-b", "root", "old"), g.credential("node-b", "admin", "old")}
	group := g.group(creds...)
	g.requireApproval("node-a", "node-b")

	last := "old"
	rotated := func(how string, code int, body string, spent int) {
		t.Helper()
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", how, code, body)
		}
		one := g.get("node-a/root")
		if one == last || g.get("node-b/root") != one || g.get("node-b/admin") != one {
			t.Fatalf("%s: the group has %q %q %q, and had %q", how, one, g.get("node-b/root"), g.get("node-b/admin"), last)
		}
		if n := g.spent(); n != spent {
			t.Fatalf("%s: %d approvals spent so far, want %d", how, n, spent)
		}
		last = one
	}
	for i, c := range creds {
		g.approve(testAPIKey, "node-a", "node-b")
		code, body := g.post(testAPIKey, "/api/credentials/%d/rotate", c)
		rotated(fmt.Sprintf("through member %d", i), code, body, 2*(i+1))
	}
	g.approve(testAPIKey, "node-a", "node-b")
	code, body := g.post(testAPIKey, "/api/credential-groups/%d/rotate", group)
	rotated("the group", code, body, 8)

	// One approval each, and no more than that: the next rotation has none.
	if code, body := g.post(testAPIKey, "/api/credentials/%d/rotate", creds[0]); code != http.StatusForbidden || g.get("node-a/root") != last {
		t.Fatalf("with no approval left: %d %s", code, body)
	}
}

// TestASharedAccountRotatesOnOneApprovalPerTarget: named through its home
// attachment, the account's home is one target and not two; named through
// another, both are asked.
func TestASharedAccountRotatesOnOneApprovalPerTarget(t *testing.T) {
	g := newGated(t, "dc", "app-1", "app-2")
	account, creds := g.shared("old", "dc", "app-1", "app-2")
	g.requireApproval("dc", "app-1", "app-2")

	for _, c := range []struct {
		how, format string
		id          int64
		asks        []string
	}{
		{"through its home", "/api/credentials/%d/rotate", creds["dc"], []string{"dc"}},
		{"through another target", "/api/credentials/%d/rotate", creds["app-1"], []string{"app-1", "dc"}},
		{"by its own route", "/api/shared-accounts/%d/rotate", account, []string{"dc"}},
	} {
		last, spent := g.get("dc/svc"), g.spent()
		g.approve(testAPIKey, c.asks...)
		if code, body := g.post(testAPIKey, c.format, c.id); code != http.StatusOK || g.get("dc/svc") == last {
			t.Fatalf("%s: %d %s", c.how, code, body)
		}
		if n := g.spent() - spent; n != len(c.asks) {
			t.Fatalf("%s: %d approvals spent, want %d", c.how, n, len(c.asks))
		}
	}
	g.approve(testAPIKey, "app-1")
	last := g.get("dc/svc")
	if code, body := g.post(testAPIKey, "/api/credentials/%d/rotate", creds["app-1"]); code != http.StatusForbidden || g.get("dc/svc") != last {
		t.Fatalf("approved for the target named and not for the home: %d %s", code, body)
	}
}

// TestARotationOutOfReachSpendsNoApproval: who may not reach one member is
// told so before the approvals of the others are used.
func TestARotationOutOfReachSpendsNoApproval(t *testing.T) {
	g := newGated(t, "node-a", "node-b")
	creds := []int64{g.credential("node-a", "root", "old"), g.credential("node-b", "root", "old")}
	group := g.group(creds...)
	vic := seedProfileUser(t, g.srv, "vaulter", "vic", "manage_credentials", "read_inventory", "connect")
	g.grant("vic", "node-a")
	g.grant("somebody-else", "node-b")
	g.requireApproval("node-a")
	g.approve(vic, "node-a")

	for _, format := range []string{"/api/credentials/%d/rotate", "/api/credential-groups/%d/rotate"} {
		id := creds[0]
		if strings.Contains(format, "groups") {
			id = group
		}
		if code, body := g.post(vic, format, id); code != http.StatusForbidden || !strings.Contains(body, "not authorized") {
			t.Fatalf("%s out of reach: %d %s", format, code, body)
		}
	}
	if n := g.spent(); n != 0 {
		t.Fatalf("%d approvals spent on rotations that were refused", n)
	}
	g.grant("vic", "node-b")
	if code, body := g.post(vic, "/api/credentials/%d/rotate", creds[0]); code != http.StatusOK || g.get("node-a/root") == "old" {
		t.Fatalf("the same approval, with both in reach: %d %s", code, body)
	}
}

// TestARemediationAsksWhatARotationAsks: a reconcile that may reset a
// password asks for every target the reset would change. A shared account is
// reset at its home, so reaching one target that holds it is not enough
// (finding FW).
func TestARemediationAsksWhatARotationAsks(t *testing.T) {
	g := newGated(t, "dc", "app-1")
	_, creds := g.shared("old", "dc", "app-1")
	g.set("app-1/svc", "changed there")
	vic := seedProfileUser(t, g.srv, "vaulter", "vic", "manage_credentials", "read_inventory", "connect")
	g.grant("vic", "app-1")
	g.grant("somebody-else", "dc")

	if code, body := g.post(vic, "/api/credentials/%d/rotate", creds["app-1"]); code != http.StatusForbidden {
		t.Fatalf("a rotation at a home out of reach: %d %s", code, body)
	}
	code, body := g.post(vic, "/api/credentials/%d/reconcile?remediate=true", creds["app-1"])
	if now := g.get("dc/svc"); now != "old" {
		t.Fatalf("a remediation reset the password at a home out of reach: %d %s", code, body)
	}
	if code != http.StatusForbidden {
		t.Fatalf("a remediation at a home out of reach: %d %s", code, body)
	}
	if rows := auditRows(t, g.st, "credential.reconcile_denied"); len(rows) != 1 || rows[0].Actor != "vic" {
		t.Fatalf("credential.reconcile_denied rows = %+v", rows)
	}
	// Looking is still what the target named allows.
	if code, body := g.post(vic, "/api/credentials/%d/reconcile", creds["app-1"]); code != http.StatusOK || !strings.Contains(body, "out_of_sync") {
		t.Fatalf("a check alone: %d %s", code, body)
	}

	// A home that asks for an approval is asked for it, once.
	g.grant("vic", "dc")
	g.requireApproval("dc")
	if code, body := g.post(vic, "/api/credentials/%d/reconcile?remediate=true", creds["app-1"]); code != http.StatusForbidden || g.get("dc/svc") != "old" {
		t.Fatalf("with no approval at the home: %d %s", code, body)
	}
	g.approve(vic, "dc")
	if code, body := g.post(vic, "/api/credentials/%d/reconcile?remediate=true", creds["app-1"]); code != http.StatusOK || !strings.Contains(body, `"remediated":true`) || g.get("dc/svc") == "old" {
		t.Fatalf("approved at the home: %d %s", code, body)
	}
	if n := g.spent(); n != 1 {
		t.Fatalf("%d approvals spent, want 1", n)
	}
}

// TestARestoreAsksWhereTheSecretIsUsed: a shared account's kept version, put
// back through one target, is what every target holding it injects next.
func TestARestoreAsksWhereTheSecretIsUsed(t *testing.T) {
	g := newGated(t, "app-1", "app-2")
	a := g.make("/api/shared-accounts", map[string]any{"name": "svc", "username": "svc", "secret": "old"})
	creds := map[string]int64{}
	for _, n := range []string{"app-1", "app-2"} {
		g.set(n+"/svc", "typed")
		creds[n] = g.make(fmt.Sprintf("/api/shared-accounts/%d/targets", a), map[string]any{"target_id": g.target[n]})
	}
	if code, m := setSecret(t, g.srv, testAPIKey, creds["app-1"], map[string]any{"secret": "typed"}); code != http.StatusOK {
		t.Fatalf("set: %d %v", code, m)
	}
	vs, err := g.st.ListCredentialSecretVersions(context.Background(), creds["app-1"])
	if err != nil || len(vs) != 1 {
		t.Fatalf("versions = %+v, %v", vs, err)
	}
	vic := seedProfileUser(t, g.srv, "vaulter", "vic", "manage_credentials", "read_inventory", "connect")
	g.grant("vic", "app-1")
	g.grant("somebody-else", "app-2")
	restore := fmt.Sprintf("/api/credentials/%d/versions/%%d/restore", creds["app-1"])
	if code, body := g.post(vic, restore, vs[0].ID); code != http.StatusForbidden || reveal(t, g.srv, creds["app-2"]) != "typed" {
		t.Fatalf("restored for a target out of reach: %d %s; app-2 injects %q", code, body, reveal(t, g.srv, creds["app-2"]))
	}
	g.grant("vic", "app-2")
	if code, body := g.post(vic, restore, vs[0].ID); code != http.StatusOK || reveal(t, g.srv, creds["app-2"]) != "old" {
		t.Fatalf("restored by who reaches both: %d %s", code, body)
	}
}

// TestAVendorsContractCoversEveryMember: a vendor whose contract covers one
// member of a group does not change the others' password, and the approval it
// holds is not spent on asking.
func TestAVendorsContractCoversEveryMember(t *testing.T) {
	g := newGated(t, "node-a", "node-b")
	creds := []int64{g.credential("node-a", "root", "old"), g.credential("node-b", "root", "old")}
	g.group(creds...)
	code, data := do(t, g.srv, http.MethodPost, "/api/vendors", testAPIKey, map[string]any{"username": "acme-tech", "org": "ACME"})
	if code != http.StatusCreated {
		t.Fatalf("vendor: %d %s", code, data)
	}
	vendor, token := int64(jsonMap(t, data)["id"].(float64)), jsonMap(t, data)["token"].(string)
	// One trusted to look after credentials, which a vendor is not made with.
	seedProfileUser(t, g.srv, "vaulter", "vic", "manage_credentials", "read_inventory", "connect")
	users, err := g.st.ListUsers(context.Background(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.Username == "acme-tech" {
			if err := g.st.UpdateUserRole(context.Background(), u.ID, "vaulter"); err != nil {
				t.Fatal(err)
			}
		}
	}
	contract := func(target string) {
		t.Helper()
		id := g.make(fmt.Sprintf("/api/vendors/%d/grants", vendor), map[string]any{"target": target, "principal": "root",
			"not_before": time.Now().Add(-time.Minute).UTC().Format(time.RFC3339), "not_after": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
		if code, body := g.post(g.approver, "/api/vendor-grants/%d/approve", id); code != http.StatusOK {
			t.Fatalf("approve the contract: %d %s", code, body)
		}
	}
	contract("node-a")
	g.requireApproval("node-a")
	g.approve(token, "node-a")

	if code, body := g.post(token, "/api/credentials/%d/rotate", creds[0]); code != http.StatusForbidden || !strings.Contains(body, "vendor") || g.get("node-b/root") != "old" {
		t.Fatalf("a member outside the contract: %d %s", code, body)
	}
	if n := g.spent(); n != 0 {
		t.Fatalf("%d approvals spent on a rotation that was refused", n)
	}
	contract("node-b")
	if code, body := g.post(token, "/api/credentials/%d/rotate", creds[0]); code != http.StatusOK || g.get("node-b/root") == "old" {
		t.Fatalf("with both in the contract: %d %s", code, body)
	}
}
