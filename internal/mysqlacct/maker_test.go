package mysqlacct_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/mysqlacct"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

const adminPassword = "Provisioner-Pa55!"

// trail is the rows a Maker wrote, each with how many statements the server
// had been sent when it was written, and the alerts.
type trail struct {
	mu     sync.Mutex
	fake   *mysqltest.Server
	rows   []row
	alerts []string
	down   bool
}

type row struct {
	actor, action, detail string
	sent                  int
}

func (tr *trail) audit(_ context.Context, actor, action, detail string) error {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.down {
		return errors.New("the trail is down")
	}
	tr.rows = append(tr.rows, row{actor, action, detail, len(tr.fake.Queries())})
	return nil
}

func (tr *trail) alert(_ context.Context, _, action, detail string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.alerts = append(tr.alerts, action+" "+detail)
}

// find is the latest row of action.
func (tr *trail) find(action string) (row, bool) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for i := len(tr.rows) - 1; i >= 0; i-- {
		if tr.rows[i].action == action {
			return tr.rows[i], true
		}
	}
	return row{}, false
}

func setup(t *testing.T, version string) (*mysqltest.Server, *memstore.Memstore, *trail, *mysqlacct.Maker) {
	t.Helper()
	fake := mysqltest.Start(t, "pam_admin", adminPassword)
	fake.SetVersion(version)
	fake.SetRole("app_reader", "SELECT ON `shop`.*")
	fake.SetRole("app_granting", "SELECT ON `shop`.* WITH GRANT OPTION")
	fake.SetRole("app_nested", "SELECT ON `shop`.*", "ROLE ops")
	st := memstore.New()
	tr := &trail{fake: fake}
	m := &mysqlacct.Maker{Record: st, Audit: tr.audit, Alert: tr.alert, Timeout: 5 * time.Second}
	return fake, st, tr, m
}

func request(fake *mysqltest.Server, template, id string) mysqlacct.Request {
	return mysqlacct.Request{Addr: fake.Addr, TargetID: 7, Target: "my-01", CredentialID: 3, User: "pam_admin",
		Secret:   func(context.Context) (string, error) { return adminPassword, nil },
		Template: template, ID: id, Holder: "session:" + id, Actor: "alice", Via: "mysql"}
}

var versions = []string{"8.4.0-pamv2-test", "11.4.4-MariaDB-pamv2-test"}

// TestAnAccountForOneSession is PAMv2's Phase 34 against the server in
// process, as MySQL and as MariaDB: the account is on record, in the store
// and in the trail, before the server is asked to make it; it is
// 'pam_<id>'@'<where the server saw PAMv2>', made with the dialect's
// statement and granted the template; the session signs in as it, sets the
// role, reads its grants and only then opens the database; and at the end it
// is dropped, on record, and its row is gone. Its password is in no row.
func TestAnAccountForOneSession(t *testing.T) {
	for _, version := range versions {
		mariadb := strings.Contains(version, "MariaDB")
		fake, st, tr, m := setup(t, version)
		ctx := context.Background()
		made, err := m.Make(ctx, request(fake, "app_reader", "0123456789abcdef"))
		if err != nil {
			t.Fatalf("%s: Make: %v", version, err)
		}
		if made.Name != "pam_0123456789abcdef" || made.Host != "127.0.0.1" || made.Template != "app_reader" {
			t.Fatalf("%s: the account: %+v", version, made.Account)
		}
		rows, _ := st.ListMySQLAccounts(ctx)
		if len(rows) != 1 || rows[0].Account != made.Name || rows[0].Host != "127.0.0.1" || rows[0].CredentialID != 3 || rows[0].Holder != "session:0123456789abcdef" || rows[0].Actor != "alice" {
			t.Fatalf("%s: the record: %+v", version, rows)
		}
		q := fake.Queries()
		create := -1
		for i, s := range q {
			if strings.HasPrefix(s, "CREATE USER ") {
				create = i
			}
		}
		if create < 0 || q[create] != mysqlacct.CreateSQL(made.Account, made.Password, mariadb) || q[create+1] != "GRANT `app_reader` TO 'pam_0123456789abcdef'@'127.0.0.1'" {
			t.Fatalf("%s: the server was sent %q", version, q)
		}
		if r, ok := tr.find(mysqlacct.ActionCreate); !ok || r.sent > create || r.actor != "alice" ||
			!strings.Contains(r.detail, "account:pam_0123456789abcdef host:\"127.0.0.1\" template:app_reader for:session:0123456789abcdef via:mysql") {
			t.Fatalf("%s: the account was not on record before it was made: %+v (CREATE USER was statement %d)", version, r, create)
		}
		if got := fake.Accounts(); len(got) != 1 || got[0] != "pam_0123456789abcdef@127.0.0.1" {
			t.Fatalf("%s: the server's accounts: %q", version, got)
		}
		cl, err := mysqlwire.Dial(ctx, mysqlwire.DialConfig{Addr: fake.Addr, User: made.Name, Password: made.Password})
		if err != nil {
			t.Fatalf("%s: signing in as the account: %v", version, err)
		}
		if err := m.Ready(ctx, made, cl, "shop"); err != nil {
			t.Fatalf("%s: Ready: %v", version, err)
		}
		q = fake.Queries()
		show := "SHOW GRANTS FOR CURRENT_USER() USING `app_reader`"
		if mariadb {
			show = "SHOW GRANTS FOR `app_reader`"
		}
		if q[len(q)-2] != "SET ROLE `app_reader`" || q[len(q)-1] != show {
			t.Fatalf("%s: the session readied with %q", version, q)
		}
		if dbs := fake.InitDBs(); len(dbs) != 1 || dbs[0] != "pam_0123456789abcdef:shop" {
			t.Fatalf("%s: the database opened as %q", version, dbs)
		}
		cl.Close()
		m.Drop(ctx, made)
		m.Drop(ctx, made) // once
		if got := fake.Accounts(); len(got) != 0 {
			t.Fatalf("%s: left on the server: %q", version, got)
		}
		if rows, _ := st.ListMySQLAccounts(ctx); len(rows) != 0 {
			t.Fatalf("%s: left on record: %+v", version, rows)
		}
		if n := strings.Count(strings.Join(fake.Queries(), "\n"), "DROP USER IF EXISTS 'pam_0123456789abcdef'@'127.0.0.1'"); n != 1 {
			t.Fatalf("%s: dropped %d times", version, n)
		}
		if _, ok := tr.find(mysqlacct.ActionDrop); !ok {
			t.Fatalf("%s: no drop on record", version)
		}
		for _, r := range tr.rows {
			if strings.Contains(r.detail, "Pm-") || strings.Contains(r.detail, adminPassword) {
				t.Fatalf("%s: a password in the trail: %s", version, r.detail)
			}
		}
		if len(tr.alerts) != 0 {
			t.Fatalf("%s: alerts: %q", version, tr.alerts)
		}
	}
}

// TestATemplateThatAdministersIsRefused: a template with GRANT OPTION, or a
// role of its own, is found by the account's own reading of its grants, a
// finding and an alert; the session never opens the database, and the
// account is dropped.
func TestATemplateThatAdministersIsRefused(t *testing.T) {
	for _, version := range versions {
		for _, template := range []string{"app_granting", "app_nested"} {
			fake, st, tr, m := setup(t, version)
			ctx := context.Background()
			made, err := m.Make(ctx, request(fake, template, "fedcba9876543210"))
			if err != nil {
				t.Fatal(err)
			}
			cl, err := mysqlwire.Dial(ctx, mysqlwire.DialConfig{Addr: fake.Addr, User: made.Name, Password: made.Password})
			if err != nil {
				t.Fatal(err)
			}
			var refused *mysqlacct.RefusedError
			if err := m.Ready(ctx, made, cl, "shop"); !errors.As(err, &refused) {
				t.Fatalf("%s %s: Ready: %v", version, template, err)
			}
			cl.Close()
			m.Drop(ctx, made)
			r, ok := tr.find(mysqlacct.ActionRefused)
			if !ok || !strings.Contains(r.detail, "template:"+template) || !strings.Contains(r.detail, "holds:") || len(tr.alerts) != 1 {
				t.Fatalf("%s %s: the refusal on record: %+v %q", version, template, r, tr.alerts)
			}
			if len(fake.InitDBs()) != 0 || len(fake.Accounts()) != 0 {
				t.Fatalf("%s %s: the database opened %q, accounts left %q", version, template, fake.InitDBs(), fake.Accounts())
			}
			if rows, _ := st.ListMySQLAccounts(ctx); len(rows) != 0 {
				t.Fatalf("%s %s: left on record: %+v", version, template, rows)
			}
		}
	}
}

// TestAMakingRefusedPartWay: nothing is made when the record or the trail
// cannot take it; a grant the server refuses leaves the account made, which
// is dropped there and then.
func TestAMakingRefusedPartWay(t *testing.T) {
	fake, st, tr, m := setup(t, versions[0])
	ctx := context.Background()
	tr.down = true
	if _, err := m.Make(ctx, request(fake, "app_reader", "0123456789abcdef")); err == nil {
		t.Fatal("made with the trail down")
	}
	tr.down = false
	if rows, _ := st.ListMySQLAccounts(ctx); len(rows) != 0 || len(fake.Accounts()) != 0 {
		t.Fatalf("with the trail down: %+v %q", rows, fake.Accounts())
	}
	if _, err := m.Make(ctx, request(fake, "app_reader", "0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Make(ctx, request(fake, "app_reader", "0123456789abcdef")); err == nil {
		t.Fatal("an account recorded twice")
	}
	before := len(fake.Queries())
	if _, err := m.Make(ctx, request(fake, "pam_reader", "aaaaaaaaaaaaaaaa")); err == nil {
		t.Fatal("a template with PAMv2's prefix")
	}
	if _, err := m.Make(ctx, request(fake, "app_reader", "not-hex")); err == nil {
		t.Fatal("an id PAMv2 did not make")
	}
	if len(fake.Queries()) != before {
		t.Fatalf("a refused request reached the server: %q", fake.Queries()[before:])
	}
	fake.SetRefuseGrant(true)
	if _, err := m.Make(ctx, request(fake, "app_reader", "bbbbbbbbbbbbbbbb")); err == nil {
		t.Fatal("made with its grant refused")
	}
	if got := fake.Accounts(); len(got) != 1 || got[0] != "pam_0123456789abcdef@127.0.0.1" {
		t.Fatalf("the half-made account was not dropped: %q", got)
	}
	if r, ok := tr.find(mysqlacct.ActionCreateFailed); !ok || !strings.Contains(r.detail, "error 1227") {
		t.Fatalf("the failed making on record: %+v", r)
	}
	if rows, _ := st.ListMySQLAccounts(ctx); len(rows) != 1 {
		t.Fatalf("records: %+v", rows)
	}
}

// TestTheSweep: a drop that fails is a finding and an alert and keeps its
// row; the sweep leaves an account whose holder beats, on whichever replica,
// drops one nobody has beaten for a lease, says a failure again on its third
// attempt, and forgets the row once the account is gone. A held account is
// beaten while it is held.
func TestTheSweep(t *testing.T) {
	fake, st, tr, m := setup(t, versions[1])
	m.Beat = 20 * time.Millisecond
	ctx := context.Background()
	made, err := m.Make(ctx, request(fake, "app_reader", "0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := st.ListMySQLAccounts(ctx)
	first := rows[0].SeenAt
	deadline := time.Now().Add(5 * time.Second)
	for rows, _ = st.ListMySQLAccounts(ctx); !rows[0].SeenAt.After(first) && time.Now().Before(deadline); rows, _ = st.ListMySQLAccounts(ctx) {
		time.Sleep(10 * time.Millisecond)
	}
	if !rows[0].SeenAt.After(first) {
		t.Fatal("a held account was not beaten")
	}
	fake.SetRefuseDrop(true)
	m.Drop(ctx, made)
	if r, ok := tr.find(mysqlacct.ActionDropFailed); !ok || len(tr.alerts) != 1 || !strings.Contains(tr.alerts[0], "the sweep drops it again") || !strings.Contains(r.detail, "error 1227") {
		t.Fatalf("the failed drop: %+v %q", r, tr.alerts)
	}
	rows, _ = st.ListMySQLAccounts(ctx)
	if len(rows) != 1 || rows[0].Attempts != 1 {
		t.Fatalf("the failed drop's row: %+v", rows)
	}
	// A second account, held by a session on another replica: it beats.
	other, err := m.Make(ctx, request(fake, "app_reader", "aaaaaaaaaaaaaaaa"))
	if err != nil {
		t.Fatal(err)
	}
	open := func(_ context.Context, r store.MySQLAccount) (mysqlwire.DialConfig, error) {
		if r.CredentialID != 3 {
			return mysqlwire.DialConfig{}, errors.New("not its credential")
		}
		return mysqlwire.DialConfig{Addr: fake.Addr, User: "pam_admin", Password: adminPassword}, nil
	}
	sweep := func(at time.Time) int {
		t.Helper()
		_ = st.TouchMySQLAccount(ctx, idOf(t, st, other.Name), at.Add(-time.Minute)) // its beat, a minute before
		n, err := m.Sweep(ctx, at, open)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	now := time.Now()
	if n := sweep(now); n != 0 { // the failed one was seen moments ago
		t.Fatalf("swept %d at once", n)
	}
	for i, at := range []time.Time{now.Add(10 * time.Minute), now.Add(12 * time.Minute), now.Add(20 * time.Minute), now.Add(30 * time.Minute)} {
		if n := sweep(at); n != 0 {
			t.Fatalf("pass %d swept %d with drops refused", i, n)
		}
	}
	rows, _ = st.ListMySQLAccounts(ctx)
	if len(rows) != 2 || rows[0].Attempts != 4 || rows[0].LastError == "" {
		t.Fatalf("after three sweeps that failed (one too soon): %+v", rows)
	}
	said := 0
	for _, a := range tr.alerts {
		if strings.Contains(a, "the sweep keeps trying") {
			said++
		}
	}
	if said != 1 {
		t.Fatalf("the sweep said its failure %d times: %q", said, tr.alerts)
	}
	fake.SetRefuseDrop(false)
	if n := sweep(now.Add(40 * time.Minute)); n != 1 {
		t.Fatalf("swept %d", n)
	}
	if got := fake.Accounts(); len(got) != 1 || got[0] != "pam_aaaaaaaaaaaaaaaa@127.0.0.1" {
		t.Fatalf("the sweep dropped the wrong account: %q", got)
	}
	rows, _ = st.ListMySQLAccounts(ctx)
	if len(rows) != 1 || rows[0].Account != other.Name {
		t.Fatalf("records after the sweep: %+v", rows)
	}
	m.Drop(ctx, other)
	if len(fake.Accounts()) != 0 {
		t.Fatalf("left: %q", fake.Accounts())
	}
	swept := false
	for _, r := range tr.rows {
		swept = swept || (r.action == mysqlacct.ActionDrop && r.actor == "system" && strings.Contains(r.detail, "via:sweep"))
	}
	if !swept {
		t.Fatal("the sweep's drop is not on record")
	}
}

func idOf(t *testing.T, st store.Store, account string) int64 {
	t.Helper()
	rows, err := st.ListMySQLAccounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Account == account {
			return r.ID
		}
	}
	return 0
}
