package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/cmdguard"
	"github.com/morandeirachema/pamv2/agentbroker/internal/dbexec"
)

const dbPolicy = `
rules:
  - id: reads-default
    tool: db_query
    agents: [bot]
    when: { args.target: billing, args.mode: { present: false } }
    effect: allow
  - id: reads-explicit
    tool: db_query
    agents: [bot]
    when: { args.target: billing, args.mode: read_only }
    effect: allow
  - id: writes
    tool: db_query
    agents: [bot]
    when: { args.target: billing, args.mode: read_write }
    effect: require_approval
    approvers: [dba]
`

// TestDBQueryJIT drives db_query through /mcp against a live PostgreSQL
// (PAM_TEST_DATABASE_URL): the role accepts only the vaulted password the agent
// never had; reads run; a write parks; the deny list and the one-statement rule
// refuse before any connection.
func TestDBQueryJIT(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	// Registered first so it runs last: t.Cleanup is LIFO, and the drops below
	// need the connection still open (a defer would close it before them).
	t.Cleanup(func() { admin.Close(ctx) })
	// A crashed earlier run leaves the table and its grant behind, and the
	// grant blocks DROP ROLE; clear both so the test heals itself.
	_, _ = admin.Exec(ctx, `DROP TABLE IF EXISTS pam_api_t`)
	_, _ = admin.Exec(ctx, `DROP ROLE IF EXISTS pam_api_test`)
	if _, err := admin.Exec(ctx, `CREATE ROLE pam_api_test LOGIN PASSWORD 'vaulted-db-pw'; CREATE TABLE IF NOT EXISTS pam_api_t (id int); INSERT INTO pam_api_t VALUES (1),(2); GRANT ALL ON pam_api_t TO pam_api_test`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, `DROP TABLE IF EXISTS pam_api_t`)
		_, _ = admin.Exec(ctx, `DROP ROLE IF EXISTS pam_api_test`)
	})
	cc := admin.Config()

	guard, _ := cmdguard.Parse(strings.NewReader(`(?i)\bDROP\s+(TABLE|DATABASE)\b`))
	h := newMCPHarnessWith(t, dbPolicy, func(o *api.Options) {
		o.Guard = guard
		o.DB = dbexec.Config{Timeout: 5 * time.Second, MaxRows: 100, SSLMode: "disable"}
	})
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "billing", "kind": "postgres", "host": cc.Host, "port": int(cc.Port), "database": cc.Database}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"kind": "bearer", "secret": "x"}, nil), 400)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "pam_api_test", "secret": "vaulted-db-pw"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	h.broker.WithApproval(h.st, h.vault, time.Hour)

	sid := h.initialize(h.botKey)
	call := func(args map[string]any) map[string]any {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": args})
		return callResult(t, out)
	}
	res := call(map[string]any{"target": "billing", "sql": "SELECT id FROM pam_api_t ORDER BY id"})
	if res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	r := res["result"].(map[string]any)
	if r["mode"] != "read_only" || r["row_count"].(float64) != 2 || r["rows"].([]any)[1].([]any)[0].(float64) != 2 || strings.Contains(res["text"].(string), "vaulted-db-pw") {
		t.Fatalf("%v", r)
	}
	// Gap G40: rows are scrubbed like every other result. A query that selects
	// the role's own password and a secret-shaped value gets neither back.
	res = call(map[string]any{"target": "billing", "sql": "SELECT 'vaulted-db-pw' AS leak, 'password=hunter2hunter2' AS cfg"})
	if res["status"] != "executed" || res["redactions"] != float64(2) {
		t.Fatalf("redaction on the database leg: %v", res)
	}
	if raw, _ := json.Marshal(res); strings.Contains(string(raw), "vaulted-db-pw") || strings.Contains(string(raw), "hunter2hunter2") || !strings.Contains(string(raw), "REDACTED:credential") {
		t.Fatalf("a secret came back in a row: %s", raw)
	}
	// A write in read_only mode: the server refuses; nothing changed.
	res = call(map[string]any{"target": "billing", "sql": "DELETE FROM pam_api_t"})
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "read-only") {
		t.Fatalf("%v", res)
	}
	// read_write parks for a human.
	res = call(map[string]any{"target": "billing", "sql": "DELETE FROM pam_api_t WHERE id = 2", "mode": "read_write"})
	if res["status"] != "pending_approval" {
		t.Fatalf("%v", res)
	}
	// Deny list and one-statement rule refuse before any connection.
	if res := call(map[string]any{"target": "billing", "sql": "DROP TABLE pam_api_t"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "blocked") {
		t.Fatalf("%v", res)
	}
	if res := call(map[string]any{"target": "billing", "sql": "SELECT 1; SELECT 2"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "one statement") {
		t.Fatalf("%v", res)
	}
	// An unknown mode matches no rule: policy denies it before the tool ever sees it.
	if res := call(map[string]any{"target": "billing", "sql": "SELECT 1", "mode": "yolo"}); res["status"] != "denied" {
		t.Fatalf("%v", res)
	}
	var n int
	_ = admin.QueryRow(ctx, `SELECT count(*) FROM pam_api_t`).Scan(&n)
	if n != 2 {
		t.Fatalf("rows changed without approval: %d", n)
	}
}
