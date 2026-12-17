package api_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/mysqlacct"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// TestMySQLAccountsPerSessionThroughTheAPI is PAMv2's Phase 34 at the
// administrator's door and in the sweep. A db_zsp credential on a mysql target
// names its template, a role (a plain identifier, never PAMv2's prefix);
// a template on anything else is refused, and so is a mysql provisioner that
// is not a password. The sweep drops, as the provisioner, an account a crash
// left behind, leaves one whose holder still beats (on any replica), and
// says why it cannot drop one whose administrative login is gone.
func TestMySQLAccountsPerSessionThroughTheAPI(t *testing.T) {
	fake := mysqltest.Start(t, "pam_admin", "Provisioner-Pa55!")
	fake.SetRole("app_reader", "SELECT ON `shop`.*")
	st := memstore.New()
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	bg := sha256.Sum256([]byte(breakGlassKey))
	resolver, err := auth.NewResolver(st, testAPIKey, hex.EncodeToString(bg[:]))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := api.New(st, v, resolver, nil, api.Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	code, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "my-01", "host": fake.Host, "port": fake.Port, "os_type": "linux", "protocol": "mysql"})
	if code != http.StatusCreated {
		t.Fatalf("a mysql target: %d %s", code, td)
	}
	tid := int64(jsonMap(t, td)["id"].(float64))
	code, pd := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "pam_admin", "secret": "Provisioner-Pa55!", "provisioner": true})
	if code != http.StatusCreated {
		t.Fatalf("the provisioner: %d %s", code, pd)
	}
	pid := int64(jsonMap(t, pd)["id"].(float64))
	for _, bad := range []map[string]any{
		{"target_id": tid, "username": "reader", "secret_type": "db_zsp"},
		{"target_id": tid, "username": "reader", "secret_type": "db_zsp", "template": "pam_reader"},
		{"target_id": tid, "username": "reader", "secret_type": "db_zsp", "template": "app`reader"},
		{"target_id": tid, "username": "reader", "secret_type": "db_zsp", "template": "none"},
		{"target_id": tid, "username": "app", "secret": "x", "template": "app_reader"},
		{"target_id": tid, "username": "key", "secret": "-----BEGIN OPENSSH PRIVATE KEY-----", "secret_type": "ssh_key", "provisioner": true},
	} {
		if code, b := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, bad); code != http.StatusUnprocessableEntity {
			t.Fatalf("%v: %d %s", bad, code, b)
		}
	}
	code, zd := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "reader", "secret_type": "db_zsp", "template": "app_reader"})
	if code != http.StatusCreated || jsonMap(t, zd)["template"] != "app_reader" {
		t.Fatalf("a db_zsp credential with its template: %d %s", code, zd)
	}
	code, gd := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "pg-01", "host": "10.0.0.9", "port": 5432, "os_type": "linux", "protocol": "postgres"})
	if code != http.StatusCreated {
		t.Fatal(code)
	}
	if code, b := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": int64(jsonMap(t, gd)["id"].(float64)), "username": "r", "secret_type": "db_zsp", "template": "app_reader"}); code != http.StatusUnprocessableEntity {
		t.Fatalf("a template on a postgres db_zsp: %d %s", code, b)
	}

	// Two accounts on the server, as sessions left them: one whose session
	// crashed, one whose session lives on another replica and beats.
	ctx := context.Background()
	admin, err := mysqlacct.OpenAdmin(ctx, mysqlwire.DialConfig{Addr: fake.Addr, User: "pam_admin", Password: "Provisioner-Pa55!"})
	if err != nil {
		t.Fatal(err)
	}
	record := func(id string) *store.MySQLAccount {
		t.Helper()
		a := mysqlacct.Account{Name: mysqlacct.Name(id), Host: "127.0.0.1", Template: "app_reader"}
		r := &store.MySQLAccount{TargetID: tid, Target: "my-01", CredentialID: pid, Account: a.Name, Host: a.Host, Template: a.Template, Holder: "session:" + id, Actor: "alice"}
		if err := st.AddMySQLAccount(ctx, r); err != nil {
			t.Fatal(err)
		}
		if err := admin.Create(a, mysqlacct.NewPassword()); err != nil {
			t.Fatal(err)
		}
		return r
	}
	crashed, alive := record("0123456789abcdef"), record("fedcba9876543210")
	admin.Close()
	if n, err := handler.SweepMySQLAccounts(ctx, time.Now()); err != nil || n != 0 {
		t.Fatalf("a sweep right away dropped %d: %v", n, err)
	}
	later := time.Now().Add(10 * time.Minute)
	if err := st.TouchMySQLAccount(ctx, alive.ID, later.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n, err := handler.SweepMySQLAccounts(ctx, later); err != nil || n != 1 {
		t.Fatalf("the sweep dropped %d: %v", n, err)
	}
	if got := fake.Accounts(); len(got) != 1 || got[0] != alive.Account+"@127.0.0.1" {
		t.Fatalf("the server's accounts after the sweep: %q", got)
	}
	rows, _ := st.ListMySQLAccounts(ctx)
	if len(rows) != 1 || rows[0].ID != alive.ID {
		t.Fatalf("the record after the sweep: %+v", rows)
	}
	evs, _ := st.ListAudit(ctx, 200)
	swept := false
	for _, e := range evs {
		swept = swept || (e.Action == mysqlacct.ActionDrop && e.Actor == "system" && strings.Contains(e.Detail, "account:"+crashed.Account) && strings.Contains(e.Detail, "via:sweep"))
	}
	if !swept {
		t.Fatal("the sweep's drop is not on record")
	}

	// Its administrative login deleted, the live one's account is a human's
	// to drop: the sweep says so, and keeps its record.
	if code, b := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/credentials/%d", pid), testAPIKey, nil); code != http.StatusNoContent {
		t.Fatalf("deleting the provisioner: %d %s", code, b)
	}
	if n, _ := handler.SweepMySQLAccounts(ctx, later.Add(time.Hour)); n != 0 {
		t.Fatalf("swept %d with its login gone", n)
	}
	rows, _ = st.ListMySQLAccounts(ctx)
	if len(rows) != 1 || rows[0].Attempts != 1 || !strings.Contains(rows[0].LastError, "by hand") {
		t.Fatalf("the record of an account nobody can drop: %+v", rows)
	}
}

// TestTheSweepNeverVerifiesLess (the review of Phase 34): the sweep signs in
// as the administrative login where the account was made and under the
// verification its door used, never less: an agent's account made against
// the system's roots is not dropped over a leg that trusts any certificate
// (the fake's is self-signed), one made under PAM_DB_UPSTREAM_CA is not
// dropped without it, one made trusting any is; and an account whose target
// has moved since is said at once, a finding and an alert, and not dropped on
// the server the target now names.
func TestTheSweepNeverVerifiesLess(t *testing.T) {
	fake := mysqltest.Start(t, "pam_admin", "Provisioner-Pa55!")
	fake.SetRole("app_reader", "SELECT ON `shop`.*")
	st := memstore.New()
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	resolver, err := auth.NewResolver(st, testAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	sink := &mysqlAlerts{}
	handler, err := api.New(st, v, resolver, nil, api.Options{Alerter: sink})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tg := &store.Target{Name: "my-01", Host: fake.Host, Port: fake.Port, OSType: "linux", Protocol: "mysql"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	prov := &store.Credential{TargetID: tg.ID, Username: "pam_admin", SecretType: "password", Provisioner: true}
	if err := st.CreateCredential(ctx, prov); err != nil {
		t.Fatal(err)
	}
	enc, _ := v.Encrypt(ctx, "Provisioner-Pa55!", store.CredentialAAD(tg.ID, prov.ID))
	if err := st.UpdateCredentialSecretEnc(ctx, prov.ID, enc); err != nil {
		t.Fatal(err)
	}
	admin, err := mysqlacct.OpenAdmin(ctx, mysqlwire.DialConfig{Addr: fake.Addr, User: "pam_admin", Password: "Provisioner-Pa55!"})
	if err != nil {
		t.Fatal(err)
	}
	made := map[string]*store.MySQLAccount{}
	for id, mode := range map[string]string{"1111111111111111": store.TLSSystemRoots, "2222222222222222": store.TLSUpstream, "3333333333333333": store.TLSAny} {
		a := mysqlacct.Account{Name: mysqlacct.Name(id), Host: "127.0.0.1", Template: "app_reader"}
		r := &store.MySQLAccount{TargetID: tg.ID, Target: tg.Name, CredentialID: prov.ID, Account: a.Name, Host: a.Host, Template: a.Template,
			Addr: fake.Addr, TLS: mode, Holder: "call:" + id, Actor: "bot"}
		if err := st.AddMySQLAccount(ctx, r); err != nil {
			t.Fatal(err)
		}
		if err := admin.Create(a, mysqlacct.NewPassword()); err != nil {
			t.Fatal(err)
		}
		made[mode] = r
	}
	admin.Close()
	later := time.Now().Add(10 * time.Minute)
	if n, err := handler.SweepMySQLAccounts(ctx, later); err != nil || n != 1 {
		t.Fatalf("the sweep dropped %d: %v", n, err)
	}
	got := fake.Accounts()
	if len(got) != 2 || strings.Contains(strings.Join(got, " "), made[store.TLSAny].Account) {
		t.Fatalf("the server's accounts after the sweep: %q", got)
	}
	rows, _ := st.ListMySQLAccounts(ctx)
	for _, r := range rows {
		if r.Attempts != 1 || r.LastError == "" {
			t.Fatalf("a row not swept under weaker verification: %+v", r)
		}
	}

	// The target repointed: nothing is dropped anywhere, and it is said at once.
	tg.Port++
	if err := st.UpdateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	moved := &store.MySQLAccount{TargetID: tg.ID, Target: tg.Name, CredentialID: prov.ID, Account: mysqlacct.Name("4444444444444444"), Host: "127.0.0.1",
		Template: "app_reader", Addr: fake.Addr, TLS: store.TLSAny, Holder: "session:4444444444444444", Actor: "alice"}
	if err := st.AddMySQLAccount(ctx, moved); err != nil {
		t.Fatal(err)
	}
	if n, _ := handler.SweepMySQLAccounts(ctx, later.Add(time.Hour)); n != 0 {
		t.Fatalf("swept %d on a moved target", n)
	}
	if !sink.has(mysqlacct.ActionDropFailed, moved.Account) {
		t.Fatal("a moved target's account was not said at once")
	}
	evs, _ := st.ListAudit(ctx, 300)
	for _, e := range evs {
		if e.Action == mysqlacct.ActionDrop && strings.Contains(e.Detail, moved.Account) {
			t.Fatalf("a moved target's account recorded as dropped: %s", e.Detail)
		}
	}
	if rows, _ := st.ListMySQLAccounts(ctx); len(rows) != 3 {
		t.Fatalf("rows: %+v", rows)
	}
}

type mysqlAlerts struct {
	mu     sync.Mutex
	events []alert.Event
}

func (a *mysqlAlerts) Notify(_ context.Context, e alert.Event) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
}

func (a *mysqlAlerts) has(typ, sub string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.events {
		if e.Type == typ && strings.Contains(e.Detail, sub) {
			return true
		}
	}
	return false
}
