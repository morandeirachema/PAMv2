package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec/mssqltest"
)

// TestMSSQLLiveDBQuery drives db_query through /mcp against a live SQL Server
// (PAM_TEST_MSSQL_URL): the login accepts only the vaulted password the agent
// never had; a read runs as the read-only user; the server's parse refuses a
// second statement and a write read_only, and nothing changed; a write parks
// and, approved, commits once.
func TestMSSQLLiveDBQuery(t *testing.T) {
	fx := mssqltest.NewLive(t)
	h := newMCPHarnessWith(t, mssqlPolicy, func(o *api.Options) {
		o.MSSQL = mssqlexec.Config{Timeout: 10 * time.Second, MaxRows: 100, TLS: fx.TLS}
	})
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "erp-sql", "kind": "mssql", "host": fx.Host, "port": fx.Port, "database": fx.Database, "ca": string(fx.CA)}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": fx.Login, "template": fx.Reader, "secret": fx.Password}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	sid := h.initialize(h.botKey)
	query := func(args map[string]any) map[string]any {
		t.Helper()
		args["target"] = "erp-sql"
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": args})
		return callResult(t, out)
	}
	res := query(map[string]any{"sql": "SELECT id, name, USER_NAME() AS who FROM dbo.pam_invoices ORDER BY id"})
	if res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	r := res["result"].(map[string]any)
	if r["row_count"].(float64) != 3 || r["run_as"] != fx.Reader || r["rows"].([]any)[0].([]any)[2] != fx.Reader || strings.Contains(res["text"].(string), fx.Password) {
		t.Fatalf("read: %v", r)
	}
	for _, sql := range []string{"SELECT 1 DELETE FROM dbo.pam_invoices", "DELETE FROM dbo.pam_invoices"} {
		if res := query(map[string]any{"sql": sql}); res["status"] != "failed" {
			t.Fatalf("%q: %v", sql, res)
		}
	}
	if n := fx.Count(t, "1 = 1"); n != 3 {
		t.Fatalf("rows changed without approval: %d", n)
	}
	var dba struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "dana", "role": "approver", "groups": []string{"dba"}}, &dba), 201)
	res = query(map[string]any{"sql": "DELETE FROM dbo.pam_invoices WHERE id = 3", "mode": "read_write"})
	if res["status"] != "pending_approval" || fx.Count(t, "1 = 1") != 3 {
		t.Fatalf("park: %v", res)
	}
	h.want(h.do("POST", "/api/approvals/"+res["call_id"].(string)+"/approve", dba.Token, nil, nil), 200)
	_, out := h.rpc(h.botKey, sid, "", "broker/resume", map[string]any{"token": res["resume_token"]})
	if res = callResult(t, out); res["status"] != "executed" || res["result"].(map[string]any)["command"] != "DELETE 1" || fx.Count(t, "1 = 1") != 2 {
		t.Fatalf("approved: %v", res)
	}
}
