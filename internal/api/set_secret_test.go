package api_test

// set_secret_test.go covers finding FU: the secret a target already has can
// be vaulted in place, and only the target decides whether it is that secret.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

func setSecret(t *testing.T, srv *httptest.Server, key string, cred int64, body map[string]any) (int, map[string]any) {
	t.Helper()
	code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/secret", cred), key, body)
	if s, _ := body["secret"].(string); s != "" && strings.Contains(string(data), s) {
		t.Fatalf("the answer carries the secret: %s", data)
	}
	return code, jsonMap(t, data)
}

// oneAccount is a server with one ssh password credential on a host that holds
// the same password.
func oneAccount(t *testing.T, st store.Store, opts api.Options) (*httptest.Server, *fleet, int64) {
	t.Helper()
	f := newFleet()
	if opts.Rotators == nil {
		opts.Rotators = map[string]rotate.Rotator{"ssh": f}
	}
	if opts.Verifiers == nil {
		opts.Verifiers = map[string]rotate.Verifier{"ssh": f}
	}
	srv, _ := newTestServerStoreOpts(t, nil, st, opts)
	cred := seedTargetCred(t, srv, "ssh", "", "first-pw")
	f.pw["t-first-pw"] = "first-pw"
	return srv, f, cred
}

// changedByHand is somebody running passwd on the host.
func (f *fleet) changedByHand(name, pw string) { f.mu.Lock(); f.pw[name] = pw; f.mu.Unlock() }

// TestAPasswordChangedOnTheHostIsVaultedAgain is the finding and its fix. The
// password is changed on the host; reconciling with remediate=true and
// rotating both sign in with the old one and fail. A wrong guess changes
// nothing. The password the host has is vaulted on the same credential, which
// is in step again and rotates as before.
func TestAPasswordChangedOnTheHostIsVaultedAgain(t *testing.T) {
	st := memstore.New()
	srv, f, cred := oneAccount(t, st, api.Options{})
	f.changedByHand("t-first-pw", "typed-on-the-host")

	path := fmt.Sprintf("/api/credentials/%d", cred)
	if _, data := do(t, srv, http.MethodPost, path+"/reconcile?remediate=true", testAPIKey, nil); jsonMap(t, data)["status"] != "out_of_sync" || jsonMap(t, data)["remediated"] != nil {
		t.Fatalf("remediate=true on a changed password: %s", data)
	}
	if code, data := do(t, srv, http.MethodPost, path+"/rotate", testAPIKey, nil); code != http.StatusBadGateway {
		t.Fatalf("rotating a changed password: %d %s", code, data)
	}

	// The host is the judge, and accept_unverified does not overrule it.
	for _, accept := range []bool{false, true} {
		if code, m := setSecret(t, srv, testAPIKey, cred, map[string]any{"secret": "a-wrong-guess", "accept_unverified": accept}); code != http.StatusUnprocessableEntity || !strings.Contains(fmt.Sprint(m["error"]), "refused this secret; nothing was changed") {
			t.Fatalf("a wrong guess (accept_unverified %v): %d %v", accept, code, m)
		}
	}
	if got := reveal(t, srv, cred); got != "first-pw" {
		t.Fatalf("a refused secret was vaulted: %q", got)
	}
	if rows := auditRows(t, st, "credential.set_secret_refused"); len(rows) != 2 || !strings.HasSuffix(rows[0].Detail, " reason:login-refused") {
		t.Fatalf("credential.set_secret_refused rows = %+v", rows)
	}

	code, m := setSecret(t, srv, testAPIKey, cred, map[string]any{"secret": "typed-on-the-host"})
	if code != http.StatusOK || m["verified"] != "yes" || int64(m["id"].(float64)) != cred || m["rotated"] != nil {
		t.Fatalf("vaulting what the host has: %d %v", code, m)
	}
	if got := reveal(t, srv, cred); got != "typed-on-the-host" {
		t.Fatalf("the vault holds %q", got)
	}
	// Kept though PAM_SECRET_VERSIONS is off: what a person typed can be undone.
	if vs := versionsOf(t, srv, cred); len(vs) != 1 || vs[0]["reason"] != "set" || vs[0]["replaced_by"] != "bootstrap-admin" {
		t.Fatalf("versions = %v", vs)
	}
	if _, data := do(t, srv, http.MethodPost, path+"/reconcile", testAPIKey, nil); jsonMap(t, data)["status"] != "in_sync" {
		t.Fatalf("reconcile after: %s", data)
	}
	if code, data := do(t, srv, http.MethodPost, path+"/rotate", testAPIKey, nil); code != http.StatusOK || f.get("t-first-pw") == "typed-on-the-host" {
		t.Fatalf("rotate after: %d %s", code, data)
	}

	// On the trail: the use before its outcome, and no secret anywhere.
	evs, err := st.ListAudit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	var use, set int64
	for _, e := range evs {
		for _, s := range []string{"first-pw ", "typed-on-the-host", "a-wrong-guess"} {
			if strings.Contains(strings.ReplaceAll(e.Detail, "t-first-pw", ""), s) {
				t.Fatalf("the trail carries a secret: %+v", e)
			}
		}
		if e.Action == "credential.use" && strings.HasSuffix(e.Detail, " op:set-secret") {
			use = max(use, e.ID)
		}
		if e.Action == "credential.set_secret" {
			set = e.ID
			if want := fmt.Sprintf("credential:%d target:t-first-pw user:root verified:yes", cred); e.Detail != want {
				t.Fatalf("credential.set_secret = %q, want %q", e.Detail, want)
			}
		}
	}
	if use == 0 || set == 0 || use > set {
		t.Fatalf("credential.use is row %d and credential.set_secret row %d; the use comes first", use, set)
	}
}

// TestATypedSecretIsRotatedToOneNobodyKnows: with rotate, the password a
// person typed is replaced at once. If the host then refuses the rotation the
// vault still holds the password that works, and the answer says both.
func TestATypedSecretIsRotatedToOneNobodyKnows(t *testing.T) {
	st := memstore.New()
	srv, f, cred := oneAccount(t, st, api.Options{})
	f.changedByHand("t-first-pw", "typed-one")
	code, m := setSecret(t, srv, testAPIKey, cred, map[string]any{"secret": "typed-one", "rotate": true})
	now := f.get("t-first-pw")
	if code != http.StatusOK || m["rotated"] != true || m["rotated_at"] == nil || now == "typed-one" {
		t.Fatalf("set and rotate: %d %v, the host holds %q", code, m, now)
	}
	if got := reveal(t, srv, cred); got != now {
		t.Fatalf("the vault holds %q and the host %q", got, now)
	}
	if n := len(auditRows(t, st, "credential.rotate")); n != 1 {
		t.Fatalf("%d credential.rotate rows, want 1", n)
	}

	f.changedByHand("t-first-pw", "typed-two")
	f.refuses["t-first-pw"] = true
	code, m = setSecret(t, srv, testAPIKey, cred, map[string]any{"secret": "typed-two", "rotate": true})
	if code != http.StatusOK || m["verified"] != "yes" || m["rotated"] != false || !strings.Contains(fmt.Sprint(m["rotate_error"]), "permission denied") {
		t.Fatalf("a rotation the host refused: %d %v", code, m)
	}
	if got := reveal(t, srv, cred); got != "typed-two" {
		t.Fatalf("the vault holds %q, want the password that works", got)
	}
	if n := len(auditRows(t, st, "credential.rotate_failed")); n != 1 {
		t.Fatalf("%d credential.rotate_failed rows, want 1", n)
	}
}

// silentHost never answers.
type silentHost struct{}

func (silentHost) Verify(context.Context, store.Target, string, string) error {
	return errors.New("dial tcp: i/o timeout")
}

// TestAnUncheckedSecretIsVaultedOnlyWhenAsked: a host that does not answer,
// and a protocol PAMv2 cannot check, change nothing unless accept_unverified
// says so, and the record then says "untested".
func TestAnUncheckedSecretIsVaultedOnlyWhenAsked(t *testing.T) {
	for _, c := range []struct {
		name, protocol, reason string
		status                 int
	}{
		{"a host that does not answer", "ssh", "unverified", http.StatusBadGateway},
		{"a protocol with no check", "postgres", "no-check", http.StatusUnprocessableEntity},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, st := newTestServerOpts(t, nil, api.Options{Verifiers: map[string]rotate.Verifier{"ssh": silentHost{}}})
			cred := seedTargetCred(t, srv, c.protocol, "", "first-pw")
			code, m := setSecret(t, srv, testAPIKey, cred, map[string]any{"secret": "new-pw"})
			if code != c.status || !strings.Contains(fmt.Sprint(m["error"]), "accept_unverified") {
				t.Fatalf("unasked: %d %v, want %d naming accept_unverified", code, m, c.status)
			}
			if got := reveal(t, srv, cred); got != "first-pw" {
				t.Fatalf("an unchecked secret was vaulted: %q", got)
			}
			if rows := auditRows(t, st, "credential.set_secret_refused"); len(rows) != 1 || !strings.HasSuffix(rows[0].Detail, " reason:"+c.reason) {
				t.Fatalf("credential.set_secret_refused rows = %+v", rows)
			}
			if code, m := setSecret(t, srv, testAPIKey, cred, map[string]any{"secret": "new-pw", "accept_unverified": true}); code != http.StatusOK || m["verified"] != "untested" {
				t.Fatalf("asked: %d %v", code, m)
			}
			if got := reveal(t, srv, cred); got != "new-pw" {
				t.Fatalf("the vault holds %q", got)
			}
			if rows := auditRows(t, st, "credential.set_secret"); len(rows) != 1 || !strings.HasSuffix(rows[0].Detail, " verified:untested") {
				t.Fatalf("credential.set_secret rows = %+v", rows)
			}
			// Undone, as a person who typed it wrong needs.
			vs := versionsOf(t, srv, cred)
			if code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/versions/%.0f/restore", cred, vs[0]["id"]), testAPIKey, nil); code != http.StatusOK {
				t.Fatalf("restore: %d %s", code, data)
			}
			if got := reveal(t, srv, cred); got != "first-pw" {
				t.Fatalf("undone, the vault holds %q", got)
			}
		})
	}
}

// countedHost counts the logins a host saw.
type countedHost struct {
	*fleet
	logins int
}

func (c *countedHost) Verify(ctx context.Context, t store.Target, u, s string) error {
	c.logins++
	return c.fleet.Verify(ctx, t, u, s)
}

// TestWhatCannotBeSetNeverReachesTheHost: each refusal that needs no answer
// from the host is made without a login there.
func TestWhatCannotBeSetNeverReachesTheHost(t *testing.T) {
	fs := &failAuditStore{Store: memstore.New()}
	host := &countedHost{fleet: newFleet()}
	srv, f, cred := oneAccount(t, fs, api.Options{CredentialFileMaxKB: 1, Verifiers: map[string]rotate.Verifier{"ssh": host}, Rotators: map[string]rotate.Rotator{}})
	host.fleet = f
	f.changedByHand("t-first-pw", "typed")
	key, err := rotate.GenerateSSHKey()
	if err != nil {
		t.Fatal(err)
	}
	file := seedTargetCred(t, srv, "ssh", "file", "license-text")
	first, err := fs.GetCredential(context.Background(), cred)
	if err != nil {
		t.Fatal(err)
	}
	code, data := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": first.TargetID, "username": "deploy", "secret": key, "secret_type": "ssh_key"})
	if code != http.StatusCreated {
		t.Fatalf("ssh_key credential: %d %s", code, data)
	}
	sshKey := int64(jsonMap(t, data)["id"].(float64))
	auditor := seedUser(t, srv, "ann", "auditor")

	refused := func(what string, want int, who string, id int64, body map[string]any, says string) {
		t.Helper()
		code, m := setSecret(t, srv, who, id, body)
		if code != want || !strings.Contains(fmt.Sprint(m["error"]), says) {
			t.Errorf("%s: %d %v, want %d saying %q", what, code, m, want, says)
		}
	}
	refused("no secret", 422, testAPIKey, cred, map[string]any{}, "secret is required")
	refused("no such credential", 404, testAPIKey, 1<<40, map[string]any{"secret": "typed"}, "")
	refused("a role that does not manage credentials", 403, auditor, cred, map[string]any{"secret": "typed"}, "")
	refused("a file", 422, testAPIKey, file, map[string]any{"secret": "typed"}, "this credential is a file")
	refused("a key for a password", 422, testAPIKey, cred, map[string]any{"secret": key}, "is a private key")
	refused("a password for a key", 422, testAPIKey, sshKey, map[string]any{"secret": "typed"}, "this credential is an ssh_key")
	refused("a rotation with no rotator", 422, testAPIKey, cred, map[string]any{"secret": "typed", "rotate": true}, "nothing was changed")
	fs.fail = true
	refused("no audit trail", 503, testAPIKey, cred, map[string]any{"secret": "typed"}, "was not tried")
	fs.fail = false
	if code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/doublelock", cred), testAPIKey, map[string]any{"holder": "dana", "password": "a-second-password"}); code >= 300 {
		t.Fatalf("doublelock: %d %s", code, data)
	}
	refused("a DoubleLocked credential", 409, testAPIKey, cred, map[string]any{"secret": "typed"}, "DoubleLocked")
	if host.logins != 0 {
		t.Fatalf("the host saw %d login(s)", host.logins)
	}
}

// TestTheSecretTheVaultHoldsIsNotNews: vaulting the same password again would
// only make an old secret look freshly changed.
func TestTheSecretTheVaultHoldsIsNotNews(t *testing.T) {
	st := memstore.New()
	srv, _, cred := oneAccount(t, st, api.Options{})
	if code, m := setSecret(t, srv, testAPIKey, cred, map[string]any{"secret": "first-pw"}); code != http.StatusConflict || !strings.Contains(fmt.Sprint(m["error"]), "already holds") {
		t.Fatalf("the same secret: %d %v", code, m)
	}
	if c, err := st.GetCredential(context.Background(), cred); err != nil || c.RotatedAt != nil {
		t.Fatalf("rotated_at was stamped: %+v %v", c, err)
	}
	if vs := versionsOf(t, srv, cred); len(vs) != 0 {
		t.Fatalf("versions = %v", vs)
	}
}

// overtaken is a host during whose login check a rotation lands in the vault.
type overtaken struct {
	st   store.Store
	cred int64
}

func (o *overtaken) Verify(ctx context.Context, _ store.Target, _, _ string) error {
	return o.st.RotateCredentialSecret(ctx, o.cred, "v2:the-rotation-won", time.Now())
}

// TestASecretSetDuringARotationDoesNotOverwriteIt: the rotation's secret is
// the one the host has now, and it stays.
func TestASecretSetDuringARotationDoesNotOverwriteIt(t *testing.T) {
	st := memstore.New()
	host := &overtaken{st: st}
	srv, _, cred := oneAccount(t, st, api.Options{Verifiers: map[string]rotate.Verifier{"ssh": host}})
	host.cred = cred
	code, m := setSecret(t, srv, testAPIKey, cred, map[string]any{"secret": "typed"})
	if code != http.StatusConflict || !strings.Contains(fmt.Sprint(m["error"]), "nothing was changed") {
		t.Fatalf("overtaken by a rotation: %d %v", code, m)
	}
	if c, err := st.GetCredential(context.Background(), cred); err != nil || c.SecretEnc != "v2:the-rotation-won" {
		t.Fatalf("the rotation's secret was overwritten: %+v %v", c, err)
	}
	if vs := versionsOf(t, srv, cred); len(vs) != 0 {
		t.Fatalf("a secret that was not displaced is kept as a version: %v", vs)
	}
	if rows := auditRows(t, st, "credential.set_secret"); len(rows) != 0 {
		t.Fatalf("the trail says it was set: %+v", rows)
	}
}

// approveOnce files and approves one single-use request for a target.
func approveOnce(t *testing.T, srv *httptest.Server, who, approver string, target int64) {
	t.Helper()
	code, data := do(t, srv, http.MethodPost, "/api/access-requests", who, map[string]any{"target_id": target, "reason": "put the password right"})
	if code != http.StatusCreated {
		t.Fatalf("request: %d %s", code, data)
	}
	if code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/access-requests/%.0f/approve", jsonMap(t, data)["id"]), approver, nil); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, data)
	}
}

// TestAGroupMemberChangedByHandIsPutRight: one member's stale password stops
// the whole group's rotation. The refusal says how to put it right, doing so
// touches that member alone, and with rotate the group is one secret again,
// for one single-use approval per target.
func TestAGroupMemberChangedByHandIsPutRight(t *testing.T) {
	f := newFleet()
	srv, st := newTestServerOpts(t, nil, api.Options{OneTimeAccess: true,
		Rotators: map[string]rotate.Rotator{"ssh": f}, Verifiers: map[string]rotate.Verifier{"ssh": f}})
	names, creds := []string{"node-a", "node-b", "node-c"}, []int64{}
	for _, n := range names {
		creds = append(creds, seedTargetCred(t, srv, "ssh", "", n))
		f.pw["t-"+n] = n
	}
	_, data := do(t, srv, http.MethodPost, "/api/credential-groups", testAPIKey, map[string]any{"name": "cluster"})
	gid := int64(jsonMap(t, data)["id"].(float64))
	for _, c := range creds {
		if code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/members", gid), testAPIKey, map[string]any{"credential_id": c}); code != http.StatusNoContent {
			t.Fatalf("add member: %d %s", code, data)
		}
	}
	f.changedByHand("t-node-b", "typed")
	ctx, targets := context.Background(), []int64{}
	for _, c := range creds {
		cr, err := st.GetCredential(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		tg, err := st.GetTarget(ctx, cr.TargetID)
		if err != nil {
			t.Fatal(err)
		}
		tg.RequireApproval = true
		if err := st.UpdateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, tg.ID)
	}
	approver := seedUser(t, srv, "dana", "admin")
	approveAll := func() {
		t.Helper()
		for _, id := range targets {
			approveOnce(t, srv, testAPIKey, approver, id)
		}
	}

	approveAll()
	code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credential-groups/%d/rotate", gid), testAPIKey, nil)
	if code != http.StatusFailedDependency || !strings.Contains(string(data), "/api/credentials/{id}/secret") {
		t.Fatalf("a group with a stale member: %d %s", code, data)
	}
	approveAll()
	code, m := setSecret(t, srv, testAPIKey, creds[1], map[string]any{"secret": "typed", "rotate": true})
	if code != http.StatusOK || m["rotated"] != true {
		t.Fatalf("set and rotate the group: %d %v", code, m)
	}
	one := f.get("t-node-a")
	if one == "node-a" || f.get("t-node-b") != one || f.get("t-node-c") != one {
		t.Fatalf("the group disagrees: %q %q %q", one, f.get("t-node-b"), f.get("t-node-c"))
	}
}

// TestASharedAccountIsToldItsPassword: a shared account with no home had no
// way to learn its new password but to be detached everywhere. It is told
// through any target that holds it, by somebody who may reach them all, and
// every target then injects it. One with a home is checked there.
func TestASharedAccountIsToldItsPassword(t *testing.T) {
	for _, home := range []string{"", "dc"} {
		t.Run("home "+home, func(t *testing.T) {
			dir := &domain{home: "dc", pw: "domain-pw"}
			at := &whereChecked{domain: dir}
			srv, st := newTestServerOpts(t, nil, api.Options{
				Rotators: map[string]rotate.Rotator{"ssh": dir}, Verifiers: map[string]rotate.Verifier{"ssh": at}})
			ids := map[string]int64{}
			for _, n := range []string{"dc", "app-1", "app-2"} {
				code, data := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": n, "host": "10.0.0.9", "port": 22, "os_type": "linux", "protocol": "ssh"})
				if code != http.StatusCreated {
					t.Fatalf("target: %d %s", code, data)
				}
				ids[n] = int64(jsonMap(t, data)["id"].(float64))
			}
			body := map[string]any{"name": "svc", "username": "svc", "secret": "domain-pw"}
			if home != "" {
				body["home_target_id"] = ids[home]
			}
			code, data := do(t, srv, http.MethodPost, "/api/shared-accounts", testAPIKey, body)
			if code != http.StatusCreated {
				t.Fatalf("shared account: %d %s", code, data)
			}
			aid := int64(jsonMap(t, data)["id"].(float64))
			creds := map[string]int64{}
			for n, id := range ids {
				code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/shared-accounts/%d/targets", aid), testAPIKey, map[string]any{"target_id": id})
				if code != http.StatusCreated {
					t.Fatalf("attach: %d %s", code, data)
				}
				creds[n] = int64(jsonMap(t, data)["id"].(float64))
			}
			dir.mu.Lock()
			dir.pw = "typed-at-the-directory"
			dir.mu.Unlock()

			// Someone who reaches one of the three may not change what the
			// others inject.
			limited := seedProfileUser(t, srv, "vaulter", "vic", "manage_credentials", "read_inventory")
			for n, id := range ids {
				who := "vic"
				if n != "app-1" {
					who = "somebody-else"
				}
				if code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", id), testAPIKey, map[string]any{"subject_type": "user", "subject": who}); code >= 300 {
					t.Fatalf("grant: %d %s", code, data)
				}
			}
			if code, m := setSecret(t, srv, limited, creds["app-1"], map[string]any{"secret": "typed-at-the-directory"}); code != http.StatusForbidden {
				t.Fatalf("by someone who reaches one target of three: %d %v", code, m)
			}
			if rows := auditRows(t, st, "credential.set_secret_denied"); len(rows) != 1 {
				t.Fatalf("credential.set_secret_denied rows = %+v", rows)
			}

			if home == "" {
				if code, m := setSecret(t, srv, testAPIKey, creds["app-1"], map[string]any{"secret": "typed-at-the-directory", "rotate": true}); code != http.StatusUnprocessableEntity || len(at.names) != 0 {
					t.Fatalf("rotating an account with no home: %d %v, logins at %v", code, m, at.names)
				}
			}
			if code, m := setSecret(t, srv, testAPIKey, creds["app-1"], map[string]any{"secret": "typed-at-the-directory"}); code != http.StatusOK || m["verified"] != "yes" {
				t.Fatalf("set: %d %v", code, m)
			}
			want := "app-1"
			if home != "" {
				want = home
			}
			if len(at.names) != 1 || at.names[0] != want {
				t.Fatalf("checked at %v, want %s once", at.names, want)
			}
			for n, c := range creds {
				if got := reveal(t, srv, c); got != "typed-at-the-directory" {
					t.Fatalf("%s injects %q", n, got)
				}
			}
		})
	}
}

// whereChecked keeps the name of each target a login was tried at.
type whereChecked struct {
	*domain
	names []string
}

func (w *whereChecked) Verify(ctx context.Context, t store.Target, u, s string) error {
	w.names = append(w.names, t.Name)
	return w.domain.Verify(ctx, t, u, s)
}

// TestWhoDependsOnTheAccountIsTold: a subscriber's notice says the secret was
// set by hand, and the answer counts the services PAMv2 did not update.
func TestWhoDependsOnTheAccountIsTold(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	srv, f, cred := oneAccount(t, st, api.Options{})
	c, err := st.GetCredential(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRotationSubscription(ctx, &store.RotationSubscription{Name: "app", URL: "https://app.example/hook", TargetID: &c.TargetID}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCredentialDependency(ctx, &store.CredentialDependency{CredentialID: cred, Kind: "windows_service", Host: "win-1", Name: "Spooler"}); err != nil {
		t.Fatal(err)
	}
	f.changedByHand("t-first-pw", "typed")
	if code, m := setSecret(t, srv, testAPIKey, cred, map[string]any{"secret": "typed"}); code != http.StatusOK || m["dependents_not_updated"] != 1.0 {
		t.Fatalf("set: %d %v", code, m)
	}
	if ns, err := st.ListRotationNotices(ctx, 0); err != nil || len(ns) != 1 || ns[0].Cause != store.RotationCauseSet {
		t.Fatalf("notices = %+v %v", ns, err)
	}
}
