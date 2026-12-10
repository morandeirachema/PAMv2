package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/dbexec"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
)

// TestDBQueryHoldsTheServersAllowList is PAMv2's Phase 10, finding DL: in
// pam-server the server's command allow-list (PAM_COMMAND_ALLOW_FILE) binds
// the agent broker's db_query as it binds the server's database proxies. A
// statement it does not hold is refused, on record, before any credential is
// opened or any connection made; one it holds goes on.
func TestDBQueryHoldsTheServersAllowList(t *testing.T) {
	allow, err := cmdguard.New([]string{`(?i)^\s*SELECT\b`})
	if err != nil {
		t.Fatal(err)
	}
	h := newMCPHarnessWith(t, dbPolicy, func(o *api.Options) {
		o.AllowGuard = allow
		o.DB = dbexec.Config{Timeout: 2 * time.Second, MaxRows: 10, SSLMode: "disable"}
	})
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "billing", "kind": "postgres", "host": "127.0.0.1", "port": 1, "database": "jobs"}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "reader", "secret": "vaulted-db-pw"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	sid := h.initialize(h.botKey)
	call := func(sql string) map[string]any {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": map[string]any{"target": "billing", "sql": sql}})
		return callResult(t, out)
	}
	res := call("DELETE FROM jobs")
	if res["status"] != "failed" || !strings.Contains(fmt.Sprint(res["reason"]), "not on the allow list") {
		t.Fatalf("a statement off the allow-list: %v", res)
	}
	if n := trailCount(t, h, store.ActionCommandBlocked, `pattern:"not-allowed"`); n != 1 {
		t.Fatalf("the refusal is on record %d times, want once", n)
	}
	// On the list, it passes the guard and reaches the (absent) database.
	res = call("SELECT 1")
	if strings.Contains(fmt.Sprint(res["reason"]), "allow list") {
		t.Fatalf("a statement on the allow-list was refused by it: %v", res)
	}
}
