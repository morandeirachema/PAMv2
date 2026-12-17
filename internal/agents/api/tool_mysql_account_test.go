package api_test

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/mysqlexec"
	"github.com/morandeirachema/pamv2/internal/mysqlacct"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	servermem "github.com/morandeirachema/pamv2/internal/store/memstore"
)

const mysqlAdminPassword = "Agents-Admin-Pa55!"

var callAccount = regexp.MustCompile(`^pam_[0-9a-f]{24}$`)

// TestMySQLDBQueryAccountPerCall is PAMv2's Phase 34 for agents, against the
// in-process server, as MySQL and as MariaDB: an ephemeral_role credential on a
// mysql target names its template, validated as the server's are; each
// db_query call has the administrative login make 'pam_<call id>'@'<host>',
// recorded in the server's store and the trail before it is made; the
// statement runs as that account, its role set and its grants checked, then
// read only; and the account is dropped after, its record gone. A template
// with GRANT OPTION is refused, a finding, and leaves nothing. No password is
// in an answer, the trail or the chain.
func TestMySQLDBQueryAccountPerCall(t *testing.T) {
	for _, version := range []string{"8.4.0-pamv2-test", "11.4.4-MariaDB-pamv2-test"} {
		fake := mysqltest.Start(t, "agents_admin", mysqlAdminPassword)
		fake.SetVersion(version)
		fake.SetRole("shop_reader", "SELECT ON `shop`.*")
		fake.SetRole("shop_granting", "SELECT ON `shop`.* WITH GRANT OPTION")
		record := servermem.New()
		h := newMCPHarnessWith(t, mysqlPolicy, func(o *api.Options) {
			o.MySQL = mysqlexec.Config{Timeout: 5 * time.Second}
			o.MySQLAccounts = record
		})
		var tgt map[string]any
		h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "shop-db", "kind": "mysql", "host": fake.Host, "port": fake.Port, "database": "shop"}, &tgt), 201)
		creds := fmt.Sprintf("/api/targets/%d/credentials", int(tgt["id"].(float64)))
		for _, bad := range []map[string]any{
			{"kind": "ephemeral_role", "username": "agents_admin", "secret": mysqlAdminPassword},
			{"kind": "ephemeral_role", "username": "agents_admin", "secret": mysqlAdminPassword, "template": "pam_reader"},
			{"kind": "ephemeral_role", "username": "agents_admin", "secret": mysqlAdminPassword, "template": "shop`reader"},
			{"kind": "ephemeral_role", "username": "agents_admin", "secret": mysqlAdminPassword, "template": "AGENTS_ADMIN"},
			{"kind": "ephemeral_role", "secret": mysqlAdminPassword, "template": "shop_reader"},
		} {
			h.want(h.do("POST", creds, adminKey, bad, nil), 400)
		}
		h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "ephemeral_role", "username": "agents_admin", "secret": mysqlAdminPassword, "template": "shop_reader"}, nil), 201)
		h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "ephemeral_role", "username": "agents_admin", "secret": mysqlAdminPassword, "template": "shop_granting"}, nil), 201)
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", int(tgt["id"].(float64))), adminKey, map[string]any{"agent": "bot"}, nil), 201)

		sid := h.initialize(h.botKey)
		call := func(args map[string]any) map[string]any {
			t.Helper()
			args["target"] = "shop-db"
			_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": args})
			return callResult(t, out)
		}
		res := call(map[string]any{"sql": "SELECT id FROM orders", "username": "shop_reader"})
		if res["status"] != "executed" {
			t.Fatalf("%s: a read: %v", version, res)
		}
		r := res["result"].(map[string]any)
		name, _ := r["username"].(string)
		if !callAccount.MatchString(name) || r["template"] != "shop_reader" || r["mode"] != "read_only" || r["row_count"].(float64) != 2 {
			t.Fatalf("%s: the read's result: %v", version, r)
		}
		if in := fake.SignedIn(); len(in) != 3 || in[0] != "agents_admin" || in[1] != name || in[2] != "agents_admin" {
			t.Fatalf("%s: the server saw sign-ins as %q", version, in)
		}
		q := fake.Queries()
		show := "SHOW GRANTS FOR CURRENT_USER() USING `shop_reader`"
		if strings.Contains(version, "MariaDB") {
			show = "SHOW GRANTS FOR `shop_reader`"
		}
		want := []string{"SELECT USER()", "", "GRANT `shop_reader` TO '" + name + "'@'127.0.0.1'", "SET ROLE `shop_reader`", show,
			"SET SESSION TRANSACTION READ ONLY", "START TRANSACTION READ ONLY", "SELECT id FROM orders", "ROLLBACK", "DROP USER IF EXISTS '" + name + "'@'127.0.0.1'"}
		if len(q) != len(want) || !strings.HasPrefix(q[1], "CREATE USER '"+name+"'@'127.0.0.1' ") {
			t.Fatalf("%s: the server was sent %q", version, q)
		}
		for i, w := range want {
			if w != "" && q[i] != w {
				t.Fatalf("%s: statement %d was %q, want %q (all: %q)", version, i, q[i], w, q)
			}
		}
		if dbs := fake.InitDBs(); len(dbs) != 1 || dbs[0] != name+":shop" {
			t.Fatalf("%s: the database opened as %q", version, dbs)
		}
		if len(fake.Accounts()) != 0 {
			t.Fatalf("%s: left on the server: %q", version, fake.Accounts())
		}
		if rows, _ := record.ListMySQLAccounts(context.Background()); len(rows) != 0 {
			t.Fatalf("%s: left on record: %+v", version, rows)
		}
		minted := q[1][strings.Index(q[1], "BY '")+4:]
		minted = minted[:strings.IndexByte(minted, '\'')]
		// A statement refused without a connection makes no account.
		if res := call(map[string]any{"sql": "DELETE FROM orders", "username": "shop_reader"}); res["status"] == "executed" || len(fake.Queries()) != len(q) {
			t.Fatalf("%s: a write in read_only: %v, the server was sent %q", version, res, fake.Queries()[len(q):])
		}

		if res := call(map[string]any{"sql": "SELECT id FROM orders", "username": "shop_granting"}); res["status"] == "executed" {
			t.Fatalf("%s: a template with GRANT OPTION ran: %v", version, res)
		}
		if len(fake.Accounts()) != 0 {
			t.Fatalf("%s: the refused call left %q", version, fake.Accounts())
		}

		var evs []map[string]any
		h.want(h.do("GET", "/api/audit?limit=5000", adminKey, nil, &evs), 200)
		seen := map[string]bool{}
		for _, e := range evs {
			d := fmt.Sprint(e["detail"])
			if strings.Contains(d, minted) || strings.Contains(d, mysqlAdminPassword) {
				t.Fatalf("%s: a password in the trail: %v", version, e)
			}
			if strings.Contains(d, "via:db_query") && e["actor"] == "bot" {
				seen[fmt.Sprint(e["action"])] = true
			}
		}
		for _, a := range []string{mysqlacct.ActionCreate, mysqlacct.ActionDrop, mysqlacct.ActionRefused} {
			if !seen[a] {
				t.Fatalf("%s: no %s row under the agent: %v", version, a, seen)
			}
		}
		for _, ev := range mustChain(t, h) {
			if strings.Contains(ev.Detail, minted) || strings.Contains(ev.Detail, mysqlAdminPassword) {
				t.Fatalf("%s: a password in the chain: %s", version, ev.Detail)
			}
		}
	}
}

// TestMySQLAccountPerCallNeedsTheRecord: without pam-server's record of the
// accounts it makes, an ephemeral_role call on a mysql target is refused, and
// nothing reaches the server.
func TestMySQLAccountPerCallNeedsTheRecord(t *testing.T) {
	fake := mysqltest.Start(t, "agents_admin", mysqlAdminPassword)
	fake.SetRole("shop_reader", "SELECT ON `shop`.*")
	h := newMCPHarnessWith(t, mysqlPolicy, func(o *api.Options) { o.MySQL = mysqlexec.Config{Timeout: 5 * time.Second} })
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "shop-db", "kind": "mysql", "host": fake.Host, "port": fake.Port, "database": "shop"}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"kind": "ephemeral_role", "username": "agents_admin", "secret": mysqlAdminPassword, "template": "shop_reader"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	sid := h.initialize(h.botKey)
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": map[string]any{"target": "shop-db", "sql": "SELECT 1"}})
	if res := callResult(t, out); res["status"] == "executed" || !strings.Contains(fmt.Sprint(res), "pam-server") {
		t.Fatalf("a per-call account without the record: %v", res)
	}
	if len(fake.Queries()) != 0 {
		t.Fatalf("the server was sent %q", fake.Queries())
	}
}

const mysqlWritePolicy = `
rules:
  - id: writes
    tool: db_query
    agents: [bot]
    when: { args.target: shop-db, args.mode: read_write }
    effect: allow
`

// TestACallsAccountIsNotChanged (the review of Phase 34): even read_write, a
// statement that would change the call's account (its password above all) is
// refused before any account is made.
func TestACallsAccountIsNotChanged(t *testing.T) {
	fake := mysqltest.Start(t, "agents_admin", mysqlAdminPassword)
	fake.SetRole("shop_reader", "SELECT ON `shop`.*")
	h := newMCPHarnessWith(t, mysqlWritePolicy, func(o *api.Options) {
		o.MySQL = mysqlexec.Config{Timeout: 5 * time.Second}
		o.MySQLAccounts = servermem.New()
	})
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "shop-db", "kind": "mysql", "host": fake.Host, "port": fake.Port, "database": "shop"}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"kind": "ephemeral_role", "username": "agents_admin", "secret": mysqlAdminPassword, "template": "shop_reader"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	sid := h.initialize(h.botKey)
	for _, sql := range []string{"SET PASSWORD = 'mine'", "ALTER USER USER() IDENTIFIED BY 'mine'"} {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": map[string]any{"target": "shop-db", "sql": sql, "mode": "read_write"}})
		if res := callResult(t, out); res["status"] == "executed" || !strings.Contains(fmt.Sprint(res), "changes an account") {
			t.Fatalf("%q: %v", sql, res)
		}
	}
	if len(fake.Queries()) != 0 {
		t.Fatalf("the server was sent %q", fake.Queries())
	}
}
