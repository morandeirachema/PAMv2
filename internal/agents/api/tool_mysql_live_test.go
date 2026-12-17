package api_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/mysqlexec"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	servermem "github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestMySQLLiveAccountPerCall is PAMv2's Phase 34 for agents on the real
// thing, MySQL 8.4 and MariaDB (CI's mysql job): db_query on an
// ephemeral_role credential runs as 'pam_<call id>'@'<PAMv2's address>',
// made by the administrative login with the template role, which grants the
// read; a write is refused; a template with GRANT OPTION runs nothing; and no account PAMv2 made is left on the server or on
// record.
func TestMySQLLiveAccountPerCall(t *testing.T) {
	live := mysqltest.RealServer(t)
	live.Admin(t, "CREATE DATABASE IF NOT EXISTS pamtest", "CREATE TABLE IF NOT EXISTS pamtest.orders (id INT PRIMARY KEY, item VARCHAR(40))",
		"REPLACE INTO pamtest.orders VALUES (1, 'widget')")
	live.Role(t, "agent_reader", "SELECT ON pamtest.*")
	live.Role(t, "agent_granting", "SELECT ON pamtest.* WITH GRANT OPTION")
	const adminPass = "Agents-Prov-Pa55-34"
	live.Account(t, "pam_agents_prov", adminPass, "CREATE USER ON *.*")
	live.Admin(t, "GRANT `agent_reader` TO 'pam_agents_prov'@'%' WITH ADMIN OPTION", "GRANT `agent_granting` TO 'pam_agents_prov'@'%' WITH ADMIN OPTION")
	record := servermem.New()
	h := newMCPHarnessWith(t, mysqlPolicy, func(o *api.Options) {
		o.MySQL = mysqlexec.Config{Timeout: 15 * time.Second}
		o.MySQLAccounts = record
	})
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "shop-db", "kind": "mysql", "host": live.Host, "port": live.Port, "database": "pamtest"}, &tgt), 201)
	id := int(tgt["id"].(float64))
	for _, tmpl := range []string{"agent_reader", "agent_granting"} {
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"kind": "ephemeral_role", "username": "pam_agents_prov", "secret": adminPass, "template": tmpl}, nil), 201)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	sid := h.initialize(h.botKey)
	call := func(args map[string]any) map[string]any {
		t.Helper()
		args["target"] = "shop-db"
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": args})
		return callResult(t, out)
	}
	res := call(map[string]any{"sql": "SELECT CURRENT_USER(), item FROM orders WHERE id = 1", "username": "agent_reader"})
	if res["status"] != "executed" {
		t.Fatalf("a read as the call's account: %v", res)
	}
	r := res["result"].(map[string]any)
	row := r["rows"].([]any)[0].([]any)
	if !callAccount.MatchString(fmt.Sprint(r["username"])) || !strings.HasPrefix(fmt.Sprint(row[0]), fmt.Sprint(r["username"])+"@") || row[1] != "widget" {
		t.Fatalf("the read's result: %v", r)
	}
	// The policy allows no read_write, and read_only refuses a write before
	// an account is made for it.
	if res := call(map[string]any{"sql": "DELETE FROM orders", "username": "agent_reader"}); res["status"] == "executed" {
		t.Fatalf("a write ran: %v", res)
	}
	if res := call(map[string]any{"sql": "SELECT 1", "username": "agent_granting"}); res["status"] == "executed" {
		t.Fatalf("a template with GRANT OPTION ran: %v", res)
	}
	if left := live.MadeAccounts(t); len(left) != 0 {
		t.Fatalf("accounts left on the server: %q", left)
	}
	if rows, _ := record.ListMySQLAccounts(context.Background()); len(rows) != 0 {
		t.Fatalf("accounts left on record: %+v", rows)
	}
	if n := live.Query(t, "SELECT COUNT(*) FROM pamtest.orders"); len(n) != 1 || n[0] != "1" {
		t.Fatalf("the table after the calls: %q", n)
	}
}
