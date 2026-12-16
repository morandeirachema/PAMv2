package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/mysqlexec"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
)

const mysqlPassword = "Vaulted-MySQL-Pa55!"

const mysqlPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: shop-reads
    tool: db_query
    agents: [bot]
    when: { args.target: shop-db, args.mode: { present: false } }
    effect: allow
  - id: shop-writes
    tool: db_query
    agents: [bot]
    when: { args.target: shop-db, args.mode: read_write }
    effect: deny
`

// TestMySQLDBQuery is PAMv2's Phase 29 for agents, against the in-process
// MySQL server that checks the vaulted password by scramble: a mysql target
// and its password credential are validated; db_query reads inside the
// server's read-only transaction and rolls back; a write there is the
// server's refusal; a rule that denies read_write keeps it from the server;
// two statements and the server's files are refused before a connection; the
// password is in no answer.
func TestMySQLDBQuery(t *testing.T) {
	srv := mysqltest.Start(t, "shop_ro", mysqlPassword)
	h := newMCPHarnessWith(t, mysqlPolicy, func(o *api.Options) { o.MySQL = mysqlexec.Config{Timeout: 5 * time.Second} })
	for _, bad := range []map[string]any{
		{"name": "shop-db", "kind": "mysql"},
		{"name": "shop-db", "kind": "mysql", "host": "db:3306"},
		{"name": "shop-db", "kind": "mysql", "host": srv.Host, "port": 70000},
		{"name": "shop-db", "kind": "mysql", "host": srv.Host, "ca": "not a certificate"},
	} {
		h.want(h.do("POST", "/api/targets", adminKey, bad, nil), 400)
	}
	var dflt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "my-defaults", "kind": "mysql", "host": "db.corp.example"}, &dflt), 201)
	if dflt["port"].(float64) != 3306 {
		t.Fatalf("default port: %v", dflt)
	}
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "shop-db", "kind": "mysql", "host": srv.Host, "port": srv.Port, "database": "shop"}, &tgt), 201)
	id := int(tgt["id"].(float64))
	creds := fmt.Sprintf("/api/targets/%d/credentials", id)
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "bearer", "secret": "x"}, nil), 400)
	h.want(h.do("POST", creds, adminKey, map[string]any{"username": "shop_ro", "secret": mysqlPassword}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	sid := h.initialize(h.botKey)
	call := func(args map[string]any) map[string]any {
		t.Helper()
		args["target"] = "shop-db"
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": args})
		return callResult(t, out)
	}
	res := call(map[string]any{"sql": "SELECT id FROM orders"})
	if res["status"] != "executed" {
		t.Fatalf("a read: %v", res)
	}
	r := res["result"].(map[string]any)
	if r["mode"] != "read_only" || r["username"] != "shop_ro" || r["row_count"].(float64) != 2 || r["rows"].([]any)[0].([]any)[0] != "SELECT id FROM orders" {
		t.Fatalf("the read's result: %v", r)
	}
	q := srv.Queries()
	if len(q) != 4 || q[0] != "SET SESSION TRANSACTION READ ONLY" || q[2] != "SELECT id FROM orders" || q[3] != "ROLLBACK" {
		t.Fatalf("the server saw %q", q)
	}
	for _, sql := range []string{"DELETE FROM orders", "DROP TABLE orders"} {
		if res := call(map[string]any{"sql": sql}); res["status"] == "executed" || !strings.Contains(fmt.Sprint(res), "read_write") {
			t.Fatalf("%q in read_only: %v", sql, res)
		}
	}
	if res := call(map[string]any{"sql": "DELETE FROM orders", "mode": "read_write"}); res["status"] == "executed" {
		t.Fatalf("a denied write ran: %v", res)
	}
	before := len(srv.Queries())
	for _, sql := range []string{"SELECT 1; DROP TABLE orders", "SELECT * FROM orders INTO OUTFILE '/tmp/o'", "SELECT LOAD_FILE('/etc/shadow')"} {
		if res := call(map[string]any{"sql": sql}); res["status"] == "executed" {
			t.Fatalf("%q ran: %v", sql, res)
		}
	}
	if len(srv.Queries()) != before {
		t.Fatalf("a refused statement reached the server: %q", srv.Queries()[before:])
	}
	if ok, refused := srv.SignIns(); ok != 1 || refused != 0 { // the reads; nothing refused signed in
		t.Fatalf("sign-ins %d, refusals %d", ok, refused)
	}
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit?limit=5000", adminKey, nil, &evs), 200)
	for _, e := range evs {
		if strings.Contains(fmt.Sprint(e["detail"]), mysqlPassword) {
			t.Fatalf("the password is in the trail: %v", e)
		}
	}
	for _, ev := range mustChain(t, h) {
		if strings.Contains(ev.Detail, mysqlPassword) {
			t.Fatalf("the password is in the chain: %s", ev.Detail)
		}
	}
}
