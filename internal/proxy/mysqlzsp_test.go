package proxy_test

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/mysqlacct"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

const mysqlProvisionerSecret = "Provisioner-Pa55-34!"

// seedMySQLZSP creates "my-zsp" at fake with its provisioner (the fake's one
// account) and a db_zsp credential for each template, named by it.
func seedMySQLZSP(t *testing.T, st store.Store, v *vault.Vault, fake *mysqltest.Server, templates map[string]string) *store.Target {
	t.Helper()
	ctx := context.Background()
	tg := &store.Target{Name: "my-zsp", Host: fake.Host, Port: fake.Port, OSType: "linux", Protocol: "mysql"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	prov := &store.Credential{TargetID: tg.ID, Username: fake.User, SecretType: store.SecretTypePassword, Provisioner: true}
	if err := st.CreateCredential(ctx, prov); err != nil {
		t.Fatal(err)
	}
	enc, err := v.Encrypt(ctx, mysqlProvisionerSecret, store.CredentialAAD(tg.ID, prov.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCredentialSecretEnc(ctx, prov.ID, enc); err != nil {
		t.Fatal(err)
	}
	for user, tmpl := range templates {
		if err := st.CreateCredential(ctx, &store.Credential{TargetID: tg.ID, Username: user, SecretType: store.SecretTypeDBZSP, Template: tmpl}); err != nil {
			t.Fatal(err)
		}
	}
	return tg
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited in vain for %s", what)
		}
	}
}

var mintedName = regexp.MustCompile(`^pam_[0-9a-f]{16}$`)

// TestMySQLGatewayAccountPerSession is PAMv2's Phase 34 for people, against
// the server in process, as MySQL and as MariaDB: a person signs in with
// their PAM key to a db_zsp credential; the provisioner makes
// 'pam_<session>'@'<host>' with the credential's template, on record before
// it is made; the session signs in as that account, not the provisioner, sets
// the role, reads its grants and opens the client's database; and when the
// person leaves, the account is dropped and its record is gone. Neither
// password is in the trail or the recording.
func TestMySQLGatewayAccountPerSession(t *testing.T) {
	for _, version := range []string{"8.4.0-pamv2-test", "11.4.4-MariaDB-pamv2-test"} {
		st, v := memstore.New(), mustVault(t)
		fake := mysqltest.Start(t, "pam_admin", mysqlProvisionerSecret)
		fake.SetVersion(version)
		fake.SetRole("app_reader", "SELECT ON `orders`.*")
		seedMySQLZSP(t, st, v, fake, map[string]string{"reader": "app_reader"})
		recDir := t.TempDir()
		addr := serveMySQLProxy(t, st, v, proxy.MySQLConfig{RecordingDir: recDir}, false)

		cl, err := dialMySQLGateway(addr, "reader@my-zsp", proxyAPIKey)
		if err != nil {
			t.Fatalf("%s: signing in through the gateway: %v", version, err)
		}
		res, err := cl.Query("SELECT name FROM customers", 0)
		if err != nil || len(res.Rows) != 2 {
			t.Fatalf("%s: a query: %+v %v", version, res, err)
		}
		in := fake.SignedIn()
		if len(in) != 2 || in[0] != "pam_admin" || !mintedName.MatchString(in[1]) {
			t.Fatalf("%s: the server saw sign-ins as %q", version, in)
		}
		name := in[1]
		if got := fake.Accounts(); len(got) != 1 || got[0] != name+"@127.0.0.1" {
			t.Fatalf("%s: the server's accounts during the session: %q", version, got)
		}
		if dbs := fake.InitDBs(); len(dbs) != 1 || dbs[0] != name+":orders" {
			t.Fatalf("%s: the client's database: %q", version, dbs)
		}
		q := fake.Queries()
		if q[len(q)-1] != "SELECT name FROM customers" || q[len(q)-3] != "SET ROLE `app_reader`" {
			t.Fatalf("%s: the server ran %q", version, q)
		}
		// The account is PAMv2's: the session cannot give it a password of
		// its own (the review of Phase 34). MySQL's also needs the current
		// one (PASSWORD REQUIRE CURRENT), which only PAMv2 knew.
		for _, sql := range []string{"SET PASSWORD = 'mine'", "ALTER USER USER() IDENTIFIED BY 'mine'"} {
			if _, err := cl.Query(sql, 0); err == nil || !strings.Contains(err.Error(), "is not changed") {
				t.Fatalf("%s: %q through the gateway: %v", version, sql, err)
			}
		}
		if got := fake.Queries(); len(got) != len(q) {
			t.Fatalf("%s: a refused statement reached the server: %q", version, got[len(q):])
		}
		create := ""
		for _, s := range q {
			if strings.HasPrefix(s, "CREATE USER ") {
				create = s
			}
		}
		if strings.Contains(version, "MariaDB") == strings.HasSuffix(create, " PASSWORD REQUIRE CURRENT") {
			t.Fatalf("%s: %q", version, create)
		}
		rows, _ := st.ListMySQLAccounts(context.Background())
		if len(rows) != 1 || rows[0].Account != name || rows[0].Holder != "session:"+strings.TrimPrefix(name, "pam_") || rows[0].Actor == "" {
			t.Fatalf("%s: the record during the session: %+v", version, rows)
		}
		cl.Close()
		waitFor(t, "the account's drop", func() bool { return len(fake.Accounts()) == 0 })
		waitFor(t, "the record's end", func() bool { rows, _ := st.ListMySQLAccounts(context.Background()); return len(rows) == 0 })
		waitFor(t, "the drop's row", func() bool { return mysqlAuditHas(t, st, mysqlacct.ActionDrop, "account:"+name) })
		for _, want := range [][]string{
			{"db.session.start", "target:my-zsp", "cred_user:reader", "via:mysql"},
			{mysqlacct.ActionCreate, "account:" + name, `host:"127.0.0.1"`, "template:app_reader", "via:mysql"},
			{"db.query", "SELECT name FROM customers"},
		} {
			if !mysqlAuditHas(t, st, want[0], want[1:]...) {
				t.Fatalf("%s: no %s row with %q", version, want[0], want[1:])
			}
		}
		evs, _ := st.ListAudit(context.Background(), 500)
		minted := ""
		for _, s := range fake.Queries() {
			if strings.HasPrefix(s, "CREATE USER ") {
				minted = s[strings.Index(s, "BY '")+4:]
				minted = minted[:strings.IndexByte(minted, '\'')]
			}
		}
		if minted == "" {
			t.Fatalf("%s: no CREATE USER", version)
		}
		for _, e := range evs {
			if strings.Contains(e.Detail, minted) || strings.Contains(e.Detail, mysqlProvisionerSecret) {
				t.Fatalf("%s: a password in the trail: %s %s", version, e.Action, e.Detail)
			}
		}
		files, _ := filepath.Glob(filepath.Join(recDir, "*"))
		for _, f := range files {
			b, _ := os.ReadFile(f) // #nosec G304 -- the test's own recording directory
			if strings.Contains(string(b), minted) || strings.Contains(string(b), mysqlProvisionerSecret) {
				t.Fatalf("%s: a password in the recording %s", version, f)
			}
		}
	}
}

// TestMySQLGatewayAccountRefusals: the provisioner opens no session of its
// own, nor does an agent's administrative login, and nothing reaches the
// server for either; a template that administers the server is a finding
// and an alert, the session is refused, and its account is dropped; a drop
// the server refuses is a finding and an alert, and its record stays for the
// sweep.
func TestMySQLGatewayAccountRefusals(t *testing.T) {
	st, v := memstore.New(), mustVault(t)
	fake := mysqltest.Start(t, "pam_admin", mysqlProvisionerSecret)
	fake.SetRole("app_reader", "SELECT ON `orders`.*")
	fake.SetRole("app_granting", "SELECT ON `orders`.* WITH GRANT OPTION")
	tg := seedMySQLZSP(t, st, v, fake, map[string]string{"reader": "app_reader", "granter": "app_granting"})
	ctx := context.Background()
	if err := st.CreateCredential(ctx, &store.Credential{TargetID: tg.ID, Username: "agents_admin", SecretType: store.SecretTypeEphemeralRole, Template: "app_reader", SecretEnc: "v2:sealed"}); err != nil {
		t.Fatal(err)
	}
	sink := &alertSink{}
	addr := serveMySQLProxy(t, st, v, proxy.MySQLConfig{Alerter: sink}, false)

	for _, login := range []string{"pam_admin@my-zsp", "agents_admin@my-zsp"} {
		if _, err := dialMySQLGateway(addr, login, proxyAPIKey); err == nil {
			t.Fatalf("%s opened a session", login)
		}
		if !mysqlAuditHas(t, st, "db.session.denied", "administrative login") {
			t.Fatalf("%s: the refusal is not on record", login)
		}
	}
	if in := fake.SignedIn(); len(in) != 0 {
		t.Fatalf("a refused login reached the server: %q", in)
	}

	if _, err := dialMySQLGateway(addr, "granter@my-zsp", proxyAPIKey); err == nil {
		t.Fatal("a template with GRANT OPTION opened a session")
	}
	waitFor(t, "the refused account's drop", func() bool { return len(fake.Accounts()) == 0 })
	if !mysqlAuditHas(t, st, mysqlacct.ActionRefused, "template:app_granting", "GRANT OPTION") || !sink.has(mysqlacct.ActionRefused, "app_granting") {
		t.Fatal("the refused template is not a finding and an alert")
	}
	if len(fake.InitDBs()) != 0 {
		t.Fatalf("a refused session opened its database: %q", fake.InitDBs())
	}

	fake.SetRefuseDrop(true)
	cl, err := dialMySQLGateway(addr, "reader@my-zsp", proxyAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	cl.Close()
	waitFor(t, "the failed drop's row", func() bool { return mysqlAuditHas(t, st, mysqlacct.ActionDropFailed, "template:app_reader") })
	if !sink.has(mysqlacct.ActionDropFailed, "the sweep drops it again") {
		t.Fatal("a failed drop raised no alert")
	}
	rows, _ := st.ListMySQLAccounts(ctx)
	if len(rows) != 1 || rows[0].Attempts != 1 || len(fake.Accounts()) != 1 {
		t.Fatalf("after a failed drop: %+v %q", rows, fake.Accounts())
	}
}
