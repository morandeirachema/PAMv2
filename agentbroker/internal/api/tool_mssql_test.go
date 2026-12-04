package api_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/cmdguard"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec/mssqltest"
)

const mssqlPassword = "Vaulted-Mssql-Pa55!"

const mssqlPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: inv-creds
    tool: list_credentials
    effect: allow
  - id: erp-reads-default
    tool: db_query
    agents: [bot]
    when: { args.target: erp-sql, args.mode: { present: false } }
    effect: allow
  - id: erp-reads-explicit
    tool: db_query
    agents: [bot]
    when: { args.target: erp-sql, args.mode: read_only }
    effect: allow
  - id: erp2-reads
    tool: db_query
    agents: [bot]
    when: { args.target: erp-sql-2, args.mode: { present: false } }
    effect: allow
  - id: erp-writes
    tool: db_query
    agents: [bot]
    when: { args.target: erp-sql, args.mode: read_write }
    effect: require_approval
    approvers: [dba]
`

// TestMSSQLDBQuery proves Phase 42 end to end against the in-process SQL
// Server: an mssql target and its credential are validated as the connector
// will use them; db_query reaches the server only over TLS under the target's
// CA, with the vaulted login the agent never had; a read runs as the
// credential's read-only user with ApplicationIntent=ReadOnly and is rolled
// back; the deny list and the escape hatches refuse before any connection,
// and the server's own parse refuses a second statement before it runs; a
// write parks and runs once after the approver; the password is in no
// response, trail row or chain row.
func TestMSSQLDBQuery(t *testing.T) {
	srv := mssqltest.New(t, "pam_login", mssqlPassword)
	srv.AddUser("pam_reader")
	cols := []mssqltest.Column{{Name: "id", Type: "int"}, {Name: "customer", Type: "nvarchar"}, {Name: "amount", Type: "decimal", Scale: 2}}
	srv.SetScript("SELECT id, customer, amount FROM dbo.invoices ORDER BY id", mssqltest.Script{Columns: cols, Rows: [][]any{{1, "acme", "1250.50"}, {2, "initech", "10.00"}}})
	srv.SetScript("SELECT note FROM dbo.ops", mssqltest.Script{Columns: []mssqltest.Column{{Name: "note", Type: "nvarchar"}}, Rows: [][]any{{"sa password is " + mssqlPassword}}})
	srv.SetScript("UPDATE dbo.invoices SET customer = N'globex' WHERE id = 2", mssqltest.Script{RowCount: 1})
	srv.SetScript("SELECT 1 DELETE FROM dbo.invoices", mssqltest.Script{Plan: []string{"SELECT", "DELETE"}})
	guard, err := cmdguard.Parse(strings.NewReader(`(?i)\bDROP\s+(TABLE|DATABASE)\b` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	h := newMCPHarnessWith(t, mssqlPolicy, func(o *api.Options) {
		o.Guard = guard
		o.MSSQL = mssqlexec.Config{Timeout: 5 * time.Second}
	})
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	ca := string(srv.CA())

	// Administration: a host that is a host, a database, a CA that is one.
	for _, bad := range []map[string]any{
		{"name": "erp-sql", "kind": "mssql", "database": "erp"},
		{"name": "erp-sql", "kind": "mssql", "host": `sql01\ERP`, "database": "erp"},
		{"name": "erp-sql", "kind": "mssql", "host": "sql01:1433", "database": "erp"},
		{"name": "erp-sql", "kind": "mssql", "host": srv.Host()},
		{"name": "erp-sql", "kind": "mssql", "host": srv.Host(), "database": "erp\x00"},
		{"name": "erp-sql", "kind": "mssql", "host": srv.Host(), "database": "erp", "port": 70000},
		{"name": "erp-sql", "kind": "mssql", "host": srv.Host(), "database": "erp", "ca": "not a certificate"},
		{"name": "erp-sql", "kind": "mssql", "host": srv.Host(), "database": "erp", "allow": []string{"GET /**"}},
	} {
		h.want(h.do("POST", "/api/targets", adminKey, bad, nil), 400)
	}
	var dflt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "sql-defaults", "kind": "mssql", "host": "sql01.corp.example", "database": "erp"}, &dflt), 201)
	if dflt["port"].(float64) != 1433 {
		t.Fatalf("default port: %v", dflt)
	}
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "erp-sql", "kind": "mssql", "host": srv.Host(), "port": srv.Port(), "database": "erp", "ca": ca}, &tgt), 201)
	id := int(tgt["id"].(float64))
	if tgt["ca"] != ca || tgt["database"] != "erp" {
		t.Fatalf("created: %v", tgt)
	}
	creds := fmt.Sprintf("/api/targets/%d/credentials", id)
	for _, bad := range []map[string]any{
		{"kind": "bearer", "secret": "x"},
		{"kind": "ephemeral_role", "username": "pam_login", "template": "db_owner", "secret": mssqlPassword}, // Phase 60: never a fixed role that administers
		{"template": "pam_reader", "secret": mssqlPassword},
		{"username": `CORP\svc`, "template": "pam_reader", "secret": mssqlPassword},
		{"username": "pam_login", "secret": mssqlPassword},
		{"username": "pam_login", "template": "dbo", "secret": mssqlPassword},
		{"username": "pam_login", "template": "PAM_LOGIN", "secret": mssqlPassword},
		{"username": "pam_login", "template": "pam_reader' WITH NO REVERT; --", "secret": mssqlPassword},
		{"username": "pam_login", "template": "pam_reader"},
	} {
		h.want(h.do("POST", creds, adminKey, bad, nil), 400)
	}
	var cred map[string]any
	h.want(h.do("POST", creds, adminKey, map[string]any{"username": "pam_login", "template": "pam_reader", "secret": mssqlPassword}, &cred), 201) // password by default
	if cred["kind"] != "password" || cred["template"] != "pam_reader" || strings.Contains(fmt.Sprint(cred), mssqlPassword) {
		t.Fatalf("credential: %v", cred)
	}
	// Not rotatable on the target in this phase.
	h.want(h.do("POST", fmt.Sprintf("/api/credentials/%d/rotate", int(cred["id"].(float64))), adminKey, nil, nil), 409)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	sid := h.initialize(h.botKey)
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": tool, "arguments": args})
		return callResult(t, out)
	}
	query := func(args map[string]any) map[string]any {
		t.Helper()
		args["target"] = "erp-sql"
		return call("db_query", args)
	}
	result := func(res map[string]any) map[string]any {
		t.Helper()
		if res["status"] != "executed" {
			t.Fatalf("not executed: %v", res)
		}
		return res["result"].(map[string]any)
	}

	// The agent sees the database, and the login by name.
	found := false
	for _, x := range result(call("list_targets", map[string]any{}))["targets"].([]any) {
		if m := x.(map[string]any); m["name"] == "erp-sql" {
			found = m["kind"] == "mssql" && m["host"] == srv.Host() && m["port"].(float64) == float64(srv.Port()) && m["database"] == "erp"
		}
	}
	if !found {
		t.Fatal("list_targets does not show the mssql target")
	}
	if cs := result(call("list_credentials", map[string]any{"target": "erp-sql"}))["credentials"].([]any); len(cs) != 1 || cs[0].(map[string]any)["username"] != "pam_login" {
		t.Fatalf("list_credentials: %v", cs)
	}

	// A read: the vaulted login, TLS, the read-only user, read-only intent,
	// the call's name on the session, rolled back.
	r := result(query(map[string]any{"sql": "SELECT id, customer, amount FROM dbo.invoices ORDER BY id"}))
	if r["mode"] != "read_only" || r["username"] != "pam_login" || r["run_as"] != "pam_reader" || r["database"] != "erp" || r["row_count"].(float64) != 2 {
		t.Fatalf("read: %v", r)
	}
	if row := r["rows"].([]any)[0].([]any); row[0].(float64) != 1 || row[1] != "acme" || row[2] != "1250.50" {
		t.Fatalf("row: %v", row)
	}
	conns := srv.Conns()
	cn := conns[len(conns)-1]
	if cn.TLS < 0x0303 || cn.Login.User != "pam_login" || !cn.Login.PasswordOK || cn.Login.Database != "erp" || !cn.Login.ReadOnlyIntent ||
		!strings.HasPrefix(cn.Login.App, "pamvmcp:bot:") || cn.RunAs != "pam_reader" || cn.Batches[len(cn.Batches)-1] != "IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION" {
		t.Fatalf("connection: %+v", cn)
	}
	// A row that prints the password cannot hand it to the agent.
	res := query(map[string]any{"sql": "SELECT note FROM dbo.ops"})
	if raw, _ := json.Marshal(res); res["status"] != "executed" || strings.Contains(string(raw), mssqlPassword) || !strings.Contains(string(raw), "REDACTED:credential") {
		t.Fatalf("echoed password: %s", raw)
	}

	// Refusals that need no connection: the deny list (command.blocked) and
	// the escape hatches.
	before := len(srv.Conns())
	for sql, want := range map[string]string{
		"DROP TABLE dbo.invoices": "blocked by the deny list",
		"drop database erp":       "blocked by the deny list",
		"SELECT * FROM OPENROWSET(BULK 'C:\\keys.txt', SINGLE_CLOB) AS k": "server-side capability",
		"EXEC master..xp_cmdshell 'whoami'":                               "server-side capability",
		"EXECUTE AS LOGIN = 'sa'":                                         "server-side capability",
	} {
		if res := query(map[string]any{"sql": sql}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), want) {
			t.Fatalf("%q: %v", sql, res)
		}
	}
	if n := len(srv.Conns()); n != before {
		t.Fatalf("a refused statement reached the server: %d connections", n-before)
	}
	// The server's parse: a second statement is refused before it runs, in
	// either mode; a write is refused read_only.
	if res := query(map[string]any{"sql": "SELECT 1 DELETE FROM dbo.invoices"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "exactly one statement") {
		t.Fatalf("two statements: %v", res)
	}
	if res := query(map[string]any{"sql": "UPDATE dbo.invoices SET customer = N'globex' WHERE id = 2", "mode": "read_only"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "read_only call runs a SELECT") {
		t.Fatalf("write read_only: %v", res)
	}
	for _, cn := range srv.Conns()[before:] {
		for _, b := range cn.Batches {
			if b == "BEGIN TRANSACTION" {
				t.Fatalf("a refused statement ran: %q", cn.Batches)
			}
		}
	}

	// A write parks for a DBA and runs once after approval, as the login,
	// committed.
	var dba struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "dana", "role": "approver", "groups": []string{"dba"}}, &dba), 201)
	before = len(srv.Conns())
	res = query(map[string]any{"sql": "UPDATE dbo.invoices SET customer = N'globex' WHERE id = 2", "mode": "read_write"})
	if res["status"] != "pending_approval" || len(srv.Conns()) != before {
		t.Fatalf("park: %v", res)
	}
	h.want(h.do("POST", "/api/approvals/"+res["call_id"].(string)+"/approve", dba.Token, nil, nil), 200)
	_, out := h.rpc(h.botKey, sid, "", "broker/resume", map[string]any{"token": res["resume_token"]})
	if r = result(callResult(t, out)); r["command"] != "UPDATE 1" || r["mode"] != "read_write" || r["run_as"] != nil {
		t.Fatalf("approved: %v", r)
	}
	if after := srv.Conns()[before:]; len(after) != 1 || after[0].RunAs != "" || after[0].Login.ReadOnlyIntent || after[0].Batches[len(after[0].Batches)-1] != "COMMIT TRANSACTION" {
		t.Fatalf("the approved write: %+v", after)
	}

	// A login the server no longer takes: refused, the error names neither
	// password.
	var t2 map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "erp-sql-2", "kind": "mssql", "host": srv.Host(), "port": srv.Port(), "database": "erp", "ca": ca}, &t2), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", int(t2["id"].(float64))), adminKey, map[string]any{"username": "pam_login", "template": "pam_reader", "secret": "Stale-Pa55-From-Last-Month"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", int(t2["id"].(float64))), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	res = call("db_query", map[string]any{"target": "erp-sql-2", "sql": "SELECT id, customer, amount FROM dbo.invoices ORDER BY id"})
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "db auth failed") || strings.Contains(res["reason"].(string), "Stale-Pa55") || strings.Contains(res["reason"].(string), mssqlPassword) {
		t.Fatalf("stale password: %v", res)
	}

	// The record: the target with its CA, the credential with its reader,
	// command.blocked for the deny list; the password in no trail or chain row.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit?limit=5000", adminKey, nil, &evs), 200)
	blocked, created, credLogged := 0, false, false
	for _, e := range evs {
		d := e["detail"].(string)
		if e["action"] == "command.blocked" && e["actor"] == "bot" && strings.Contains(d, "tool:db_query") {
			blocked++
		}
		created = created || (e["action"] == "target.create" && strings.Contains(d, "kind:mssql") && strings.Contains(d, "ca:sha256:"))
		credLogged = credLogged || (e["action"] == "credential.create" && strings.Contains(d, "read_as:pam_reader"))
		if strings.Contains(d, mssqlPassword) {
			t.Fatalf("password in audit: %s", d)
		}
	}
	if blocked != 2 || !created || !credLogged {
		t.Fatalf("trail: %d blocked, target %v, credential %v", blocked, created, credLogged)
	}
	for _, ev := range mustChain(t, h) {
		if strings.Contains(ev.Detail, mssqlPassword) {
			t.Fatal("password in chain")
		}
	}
}
