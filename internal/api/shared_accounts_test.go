package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
	"github.com/morandeirachema/pamv2/internal/winrm"
)

// domain is a directory: one account whose password lives at one controller
// and is what every member server accepts. A rotation changes it only at the
// controller and only when shown the current password, as a real one does.
type domain struct {
	mu   sync.Mutex
	home string
	pw   string
	at   []string // where each rotation ran
}

func (d *domain) Rotate(_ context.Context, t store.Target, _, old, newSecret string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.at = append(d.at, t.Name)
	if t.Name != d.home {
		return fmt.Errorf("%s: a member server cannot change a domain password", t.Name)
	}
	if old != d.pw {
		return fmt.Errorf("%s: authentication failed", t.Name)
	}
	d.pw = newSecret
	return nil
}

func (d *domain) Verify(_ context.Context, _ store.Target, _, secret string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if secret != d.pw {
		return fmt.Errorf("%w: authentication failed", rotate.ErrLoginRefused)
	}
	return nil
}

func (d *domain) state() (string, []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pw, append([]string(nil), d.at...)
}

// TestOneAccountManyTargets is PAMv2's Phase 18 at the API and the agents'
// door: an account vaulted once and attached to four targets is opened at
// each under that target's grants alone; one rotation, asked through any
// attachment, runs once at the account's home and changes what both granted
// targets inject; an agent granted two targets cannot use it at the third;
// and what the account cannot take (a second lock, a group) is refused.
func TestOneAccountManyTargets(t *testing.T) {
	ctx := context.Background()
	fake := &fakeWinRM{result: winrm.Result{Stdout: "corp\\svc\r\n"}}
	dir := &domain{home: "dc", pw: "first-domain-pw"}
	mk, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(mk)
	if err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	resolver, err := auth.NewResolver(st, testAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := api.New(st, v, resolver, nil, api.Options{WinRM: fake,
		Rotators: map[string]rotate.Rotator{"winrm": dir}, Verifiers: map[string]rotate.Verifier{"winrm": dir}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	door := handler.AgentDoor()
	admin := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		code, data := do(t, srv, method, path, testAPIKey, body)
		out := map[string]any{}
		if len(data) > 0 && data[0] == '{' {
			out = jsonMap(t, data)
		}
		return code, out
	}

	ids := map[string]int64{}
	for _, name := range []string{"dc", "win-a", "win-b", "win-c"} {
		code, td := admin(http.MethodPost, "/api/targets", map[string]any{"name": name, "host": "10.0.0.9", "port": 5985, "os_type": "windows", "protocol": "winrm"})
		if code != http.StatusCreated {
			t.Fatalf("target %s: %d %v", name, code, td)
		}
		ids[name] = int64(td["id"].(float64))
	}
	code, acct := admin(http.MethodPost, "/api/shared-accounts", map[string]any{
		"name": "corp-svc", "username": "svc", "secret": "first-domain-pw", "home_target_id": ids["dc"]})
	if code != http.StatusCreated {
		t.Fatalf("create shared account: %d %v", code, acct)
	}
	if _, leaked := acct["secret_enc"]; leaked {
		t.Fatal("the account's envelope was serialized")
	}
	aid := int64(acct["id"].(float64))
	creds := map[string]int64{}
	for _, name := range []string{"dc", "win-a", "win-b", "win-c"} {
		code, c := admin(http.MethodPost, fmt.Sprintf("/api/shared-accounts/%d/targets", aid), map[string]any{"target_id": ids[name]})
		if code != http.StatusCreated || int64(c["shared_account_id"].(float64)) != aid {
			t.Fatalf("attach to %s: %d %v", name, code, c)
		}
		creds[name] = int64(c["id"].(float64))
	}
	if code, _ := admin(http.MethodPost, fmt.Sprintf("/api/shared-accounts/%d/targets", aid), map[string]any{"target_id": ids["win-a"]}); code != http.StatusConflict {
		t.Fatalf("attached twice to one target: %d", code)
	}
	reveal := func(name string) string {
		t.Helper()
		code, out := admin(http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", creds[name]), nil)
		if code != http.StatusOK {
			t.Fatalf("reveal at %s: %d %v", name, code, out)
		}
		return out["secret"].(string)
	}
	if reveal("win-a") != "first-domain-pw" || reveal("win-c") != "first-domain-pw" {
		t.Fatal("one envelope did not open at every target")
	}

	// The agent: granted win-a and win-b, not win-c.
	for _, name := range []string{"win-a", "win-b"} {
		if code, out := admin(http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", ids[name]), map[string]any{"subject_type": "agent", "subject": "bot"}); code != http.StatusCreated {
			t.Fatalf("grant %s: %d %v", name, code, out)
		}
	}
	if code, out := admin(http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", ids["win-c"]), map[string]any{"subject_type": "agent", "subject": "other-bot"}); code != http.StatusCreated {
		t.Fatalf("grant win-c: %d %v", code, out)
	}
	injected := func(target string) (string, error) {
		t.Helper()
		fake.mu.Lock()
		fake.gotPass = ""
		fake.mu.Unlock()
		_, _, err := door.Exec(ctx, "winrm_exec", "bot", "", map[string]any{"target": target, "command": "whoami"})
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return fake.gotPass, err
	}
	for _, name := range []string{"win-a", "win-b"} {
		if pw, err := injected(name); err != nil || pw != "first-domain-pw" {
			t.Fatalf("the agent at %s: injected %q, %v", name, pw, err)
		}
	}
	if pw, err := injected("win-c"); err == nil || pw != "" {
		t.Fatalf("the agent used the account at a target it holds no grant to: %q %v", pw, err)
	}
	if got, err := door.AdmitIDs(ctx, "bot", "win-c", ""); err == nil && len(got) > 0 {
		t.Fatalf("the door admitted the account at win-c: %v", got)
	}

	// One rotation, asked through win-a, runs at the home and nowhere else.
	if code, out := admin(http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", creds["win-a"]), nil); code != http.StatusOK || out["target"] != "dc" {
		t.Fatalf("rotate through win-a: %d %v", code, out)
	}
	newPW, at := dir.state()
	if newPW == "first-domain-pw" || len(at) != 1 || at[0] != "dc" {
		t.Fatalf("the rotation ran at %v and left %q", at, newPW)
	}
	for _, name := range []string{"win-a", "win-b"} {
		if pw, err := injected(name); err != nil || pw != newPW {
			t.Fatalf("after one rotation the agent at %s injected %q (%v), want the new password", name, pw, err)
		}
	}
	if reveal("win-c") != newPW || reveal("dc") != newPW {
		t.Fatal("a target the rotation did not touch kept the old password")
	}
	// And from the account's own route.
	if code, out := admin(http.MethodPost, fmt.Sprintf("/api/shared-accounts/%d/rotate", aid), nil); code != http.StatusOK {
		t.Fatalf("rotate the account: %d %v", code, out)
	}
	if third, at := dir.state(); third == newPW || len(at) != 2 || reveal("win-b") != third {
		t.Fatalf("the account's rotation: at %v", at)
	}
	if rows := auditRows(t, st, "credential.rotate"); len(rows) != 2 || !strings.Contains(rows[0].Detail, "target:dc") {
		t.Fatalf("want one credential.rotate row per rotation, at the home: %+v", rows)
	}

	// What an attachment cannot take.
	if code, _ := admin(http.MethodPost, fmt.Sprintf("/api/credentials/%d/doublelock", creds["win-a"]), map[string]any{"holder": "dana", "password": "a-long-enough-double-lock-password"}); code != http.StatusConflict {
		t.Fatalf("an attachment double-locked: %d", code)
	}
	_, g := admin(http.MethodPost, "/api/credential-groups", map[string]any{"name": "g1"})
	if code, _ := admin(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/members", int64(g["id"].(float64))), map[string]any{"credential_id": creds["win-a"]}); code != http.StatusConflict {
		t.Fatalf("an attachment joined a credential group: %d", code)
	}
	if code, _ := admin(http.MethodDelete, fmt.Sprintf("/api/shared-accounts/%d", aid), nil); code != http.StatusConflict {
		t.Fatalf("an attached account deleted: %d", code)
	}
	// An account with no home is not rotated by PAMv2.
	_, homeless := admin(http.MethodPost, "/api/shared-accounts", map[string]any{"name": "no-home", "username": "x", "secret": "s"})
	if code, _ := admin(http.MethodPost, fmt.Sprintf("/api/shared-accounts/%d/rotate", int64(homeless["id"].(float64))), nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("an account with no home rotated: %d", code)
	}
	if code, _ := admin(http.MethodPost, "/api/shared-accounts", map[string]any{"name": "a-file", "username": "x", "secret": "s", "secret_type": "file"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a file secret shared: %d", code)
	}
	if n := len(auditRows(t, st, "shared_account.attach")); n != 4 {
		t.Fatalf("want one shared_account.attach row per target, got %d", n)
	}
}

// TestAGroupBecomesASharedAccount (PAMv2's Phase 18): a credential group of
// one account on three targets becomes a shared account only with the
// operator's consent, after a plan that changes nothing, and only when its
// members agree; the members keep their ids and open the one envelope, and
// the group is gone.
func TestAGroupBecomesASharedAccount(t *testing.T) {
	_, do2, _, st, creds, gid := groupFixture(t)
	share := fmt.Sprintf("/api/credential-groups/%d/share", gid)
	// A home that is no member's target stops it, and the plan changes nothing.
	code, data := do2(http.MethodPost, share, map[string]any{"name": "cluster-admin-acct", "home_target_id": 1 << 40, "confirm": true})
	if code != http.StatusConflict || !strings.Contains(string(data), "the home is not a member") || !strings.Contains(string(data), `"done":false`) {
		t.Fatalf("the plan with a stop: %d %s", code, data)
	}
	code, data = do2(http.MethodPost, share, map[string]any{"name": "cluster-admin-acct"})
	if code != http.StatusOK || strings.Contains(string(data), `"stops"`) || !strings.Contains(string(data), `"username":"root"`) {
		t.Fatalf("the plan: %d %s", code, data)
	}
	if all, _ := st.ListSharedAccounts(context.Background()); len(all) != 0 {
		t.Fatal("a plan changed something")
	}
	// Same name, different secrets: confirmed, it is refused.
	if code, data := do2(http.MethodPost, share, map[string]any{"name": "cluster-admin-acct", "confirm": true}); code != http.StatusConflict || !strings.Contains(string(data), "rotate the group first") {
		t.Fatalf("members that disagree: %d %s", code, data)
	}
	if code, data := do2(http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/rotate", gid), nil); code != http.StatusOK {
		t.Fatalf("rotate the group: %d %s", code, data)
	}
	agreed := revealed(t, do2, creds[0])
	code, data = do2(http.MethodPost, share, map[string]any{"name": "cluster-admin-acct", "confirm": true})
	if code != http.StatusCreated || !strings.Contains(string(data), `"done":true`) {
		t.Fatalf("the share: %d %s", code, data)
	}
	for _, id := range creds {
		c, err := st.GetCredential(context.Background(), id)
		if err != nil || c.SharedAccountID == nil {
			t.Fatalf("member %d not adopted: %+v %v", id, c, err)
		}
		if revealed(t, do2, id) != agreed {
			t.Fatalf("member %d opens another secret", id)
		}
	}
	if _, err := st.GetCredentialGroup(context.Background(), gid); err != store.ErrNotFound {
		t.Fatalf("the group outlived the account: %v", err)
	}
	if n := len(auditRows(t, st, "shared_account.share")); n != 1 {
		t.Fatalf("want one shared_account.share row, got %d", n)
	}
}

// TestAttachingNeedsTheAccountsReach (fixed in v0.3.1): attaching a shared
// account opens its one secret under the new target's grants, so the caller
// must reach the account where it already is. manage_credentials and a grant
// on a target of one's own carried a production account onto it.
func TestAttachingNeedsTheAccountsReach(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{})
	ids := map[string]int64{}
	for _, name := range []string{"prod-dc", "dev-box"} {
		code, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": name, "host": "10.0.0.9", "port": 22, "os_type": "linux", "protocol": "ssh"})
		if code != http.StatusCreated {
			t.Fatalf("target %s: %d %s", name, code, td)
		}
		ids[name] = int64(jsonMap(t, td)["id"].(float64))
	}
	for target, who := range map[string]string{"prod-dc": "the-dba", "dev-box": "mallory"} {
		if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", ids[target]), testAPIKey,
			map[string]any{"subject_type": "user", "subject": who}); code != http.StatusCreated {
			t.Fatalf("grant %s: %d %s", target, code, d)
		}
	}
	code, ad := do(t, srv, http.MethodPost, "/api/shared-accounts", testAPIKey, map[string]any{
		"name": "domain-admin", "username": "da", "secret": "crown-jewels", "home_target_id": ids["prod-dc"]})
	if code != http.StatusCreated {
		t.Fatalf("account: %d %s", code, ad)
	}
	aid := int64(jsonMap(t, ad)["id"].(float64))
	if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/shared-accounts/%d/targets", aid), testAPIKey, map[string]any{"target_id": ids["prod-dc"]}); code != http.StatusCreated {
		t.Fatalf("attach at home: %d %s", code, d)
	}

	mallory := seedProfileUser(t, srv, "dev-credentials", "mallory", "manage_credentials", "read_inventory", "reveal_secret")
	if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/shared-accounts/%d/targets", aid), mallory, map[string]any{"target_id": ids["dev-box"]}); code != http.StatusForbidden {
		t.Fatalf("mallory carried prod's account onto her dev box: %d %s", code, d)
	}
	if code, d := do(t, srv, http.MethodPost, "/api/shared-accounts", mallory, map[string]any{
		"name": "homed-at-prod", "username": "x", "secret": "y", "home_target_id": ids["prod-dc"]}); code != http.StatusForbidden {
		t.Fatalf("mallory named prod as a home: %d %s", code, d)
	}
	// Her own account, homed where she reaches, attaches to her own box.
	code, own := do(t, srv, http.MethodPost, "/api/shared-accounts", mallory, map[string]any{
		"name": "dev-svc", "username": "svc", "secret": "dev-pw", "home_target_id": ids["dev-box"]})
	if code != http.StatusCreated {
		t.Fatalf("mallory's own account: %d %s", code, own)
	}
	if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/shared-accounts/%d/targets", int64(jsonMap(t, own)["id"].(float64))), mallory, map[string]any{"target_id": ids["dev-box"]}); code != http.StatusCreated {
		t.Fatalf("mallory's own account on her own box: %d %s", code, d)
	}
	// The administrator still attaches anywhere.
	if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/shared-accounts/%d/targets", aid), testAPIKey, map[string]any{"target_id": ids["dev-box"]}); code != http.StatusCreated {
		t.Fatalf("the administrator's attach: %d %s", code, d)
	}
}
