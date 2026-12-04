package api_test

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/dbexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

const rotDBPolicy = `
rules:
  - id: reads
    tool: db_query
    agents: [bot]
    when: { args.target: ledger }
    effect: allow
`

// TestRotationPostgres rotates a role's password on a live PostgreSQL
// (PAM_TEST_DATABASE_URL): the role changes its own password over a session
// the old one opened, as a SCRAM verifier; the old password stops logging in,
// the new one is proven before the vault moves, and the agent's next db_query
// runs with it. A role with CONNECTION LIMIT 1 cannot hold its session and
// prove the new password beside it: that rotation is put back, and the old
// password still logs in.
func TestRotationPostgres(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	logs := captureLogs(t)
	seq := &pwSeq{}
	defer api.SetRotationPasswordForTest(seq.next)()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close(ctx) })
	cleanup := func() {
		_, _ = admin.Exec(ctx, `DROP TABLE IF EXISTS pam36_t`)
		_, _ = admin.Exec(ctx, `DROP ROLE IF EXISTS pam36_rot`)
		_, _ = admin.Exec(ctx, `DROP ROLE IF EXISTS pam36_lim`)
	}
	cleanup()
	if _, err := admin.Exec(ctx, `CREATE ROLE pam36_rot LOGIN PASSWORD 'pg-original-36'; CREATE ROLE pam36_lim LOGIN PASSWORD 'pg-limited-36' CONNECTION LIMIT 1; CREATE TABLE pam36_t (id int); INSERT INTO pam36_t VALUES (7); GRANT SELECT ON pam36_t TO pam36_rot`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	cc := admin.Config()
	login := func(user, pw string) error {
		cfg := cc.Copy()
		cfg.User, cfg.Password = user, pw
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			return err
		}
		return c.Close(ctx)
	}

	h := newMCPHarnessWith(t, rotDBPolicy, func(o *api.Options) {
		o.DB = dbexec.Config{Timeout: 5 * time.Second, MaxRows: 100, SSLMode: "disable"}
	})
	var tgt, c1, c2 map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "ledger", "kind": "postgres", "host": cc.Host, "port": int(cc.Port), "database": cc.Database}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "pam36_rot", "secret": "pg-original-36"}, &c1), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "pam36_lim", "secret": "pg-limited-36"}, &c2), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	id1, id2 := int64(c1["id"].(float64)), int64(c2["id"].(float64))

	resp := h.do("POST", fmt.Sprintf("/api/credentials/%d/rotate", id1), adminKey, nil, nil)
	h.want(resp, 200)
	b1, _ := io.ReadAll(resp.Body)
	first := seq.all()[0]
	if login("pam36_rot", "pg-original-36") == nil {
		t.Fatal("the old password still logs in")
	}
	if err := login("pam36_rot", first); err != nil {
		t.Fatalf("the new password does not log in: %v", err)
	}
	// The server stores a SCRAM verifier, never the password.
	var stored string
	if err := admin.QueryRow(ctx, `SELECT rolpassword FROM pg_authid WHERE rolname = 'pam36_rot'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "SCRAM-SHA-256$4096:") || strings.Contains(stored, first) {
		t.Fatalf("stored %q", stored)
	}
	if vaultOpens(t, h.st, h.vault, id1) != first {
		t.Fatal("the vault did not follow")
	}
	sid := h.initialize(h.botKey)
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": map[string]any{"target": "ledger", "sql": "SELECT id FROM pam36_t", "username": "pam36_rot"}})
	if res := callResult(t, out); res["status"] != "executed" {
		t.Fatalf("db_query after rotation: %v", res)
	}

	// CONNECTION LIMIT 1: the held session takes the only slot, the proof
	// cannot log in, and the old password is put back.
	var fail map[string]string
	resp = h.do("POST", fmt.Sprintf("/api/credentials/%d/rotate", id2), adminKey, nil, &fail)
	h.want(resp, 502)
	b2, _ := io.ReadAll(resp.Body)
	if fail["stage"] != "verify" || fail["state"] != "rolled_back" {
		t.Fatalf("limited role: %s", b2)
	}
	if err := login("pam36_lim", "pg-limited-36"); err != nil {
		t.Fatalf("the old password was not put back: %v", err)
	}
	if vaultOpens(t, h.st, h.vault, id2) != "pg-limited-36" {
		t.Fatal("the vault moved on a failed rotation")
	}
	if n := len(auditActions(t, h.st, store.ActionCredentialRotated)); n != 1 {
		t.Fatalf("%d rotated rows", n)
	}
	noSecretAnywhere(t, h.st, logs, []string{string(b1), string(b2)}, append(seq.all(), "pg-original-36", "pg-limited-36")...)
}
