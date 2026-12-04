package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/dbexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

const ephemeralPolicy = `
rules:
  - id: warehouse
    tool: db_query
    agents: [bot]
    when: { args.target: warehouse }
    effect: allow
  - id: inventory
    tool: list_credentials
    agents: [bot]
    effect: allow
`

// passwords records every ephemeral role password the tool generated.
type passwords struct {
	mu   sync.Mutex
	seen []string
}

func (p *passwords) next() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	pw := fmt.Sprintf("ephemeral-role-pw-%02d-%s", len(p.seen), strings.Repeat("q", 24))
	p.seen = append(p.seen, pw)
	return pw
}

func (p *passwords) all() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.seen...)
}

// TestEphemeralCredential covers what needs no database (Phase 35): an
// ephemeral_role credential is a postgres-only kind that requires a template
// of a safe shape, distinct from the administrative login; the template is
// listed and audited, the secret never; `username` picks it by its template;
// and a statement refused without a connection mints nothing.
func TestEphemeralCredential(t *testing.T) {
	pw := &passwords{}
	t.Cleanup(api.SetRolePasswordForTest(pw.next))
	h := newMCPHarnessWith(t, ephemeralPolicy, func(o *api.Options) {
		o.DB = dbexec.Config{Timeout: time.Second, SSLMode: "disable"}
	})
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "warehouse", "kind": "postgres", "host": "127.0.0.1", "port": 1, "database": "dw"}, &tgt), 201)
	id := int(tgt["id"].(float64))
	creds := fmt.Sprintf("/api/targets/%d/credentials", id)
	const adminPW = "admin-vaulted-pw-for-minting"
	for _, bad := range []map[string]any{
		{"kind": "ephemeral_role", "username": "pam_admin", "secret": adminPW},
		{"kind": "ephemeral_role", "username": "pam_admin", "secret": adminPW, "template": "pg_read_server_files"},
		{"kind": "ephemeral_role", "username": "pam_admin", "secret": adminPW, "template": `ro"; DROP ROLE x; --`},
		{"kind": "ephemeral_role", "username": "pam_admin", "secret": adminPW, "template": "pam_admin"},
		{"kind": "ephemeral_role", "secret": adminPW, "template": "reporting_ro"},
	} {
		h.want(h.do("POST", creds, adminKey, bad, nil), 400)
	}
	var ssh map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "jump", "host": "10.0.0.7"}, &ssh), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", int(ssh["id"].(float64))), adminKey,
		map[string]any{"kind": "ephemeral_role", "username": "root", "secret": adminPW, "template": "reporting_ro"}, nil), 400)

	var made map[string]any
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "ephemeral_role", "username": "pam_admin", "secret": adminPW, "template": "reporting_ro"}, &made), 201)
	if made["template"] != "reporting_ro" || made["kind"] != "ephemeral_role" {
		t.Fatalf("%v", made)
	}
	// A template given with another kind is not kept.
	var plain map[string]any
	h.want(h.do("POST", creds, adminKey, map[string]any{"username": "app", "secret": "app-pw-0123456789", "template": "ignored"}, &plain), 201)
	if _, has := plain["template"]; has {
		t.Fatalf("template kept on a password credential: %v", plain)
	}
	var list []map[string]any
	h.want(h.do("GET", creds, adminKey, nil, &list), 200)
	if raw, _ := json.Marshal(list); len(list) != 2 || list[0]["template"] != "reporting_ro" || strings.Contains(string(raw), adminPW) || strings.Contains(string(raw), "secret") {
		t.Fatalf("%s", raw)
	}
	evs, _ := h.st.ListAudit(t.Context(), 0)
	found := false
	for _, ev := range evs {
		if ev.Action == "credential.create" && strings.Contains(ev.Detail, "kind:ephemeral_role") {
			found = strings.Contains(ev.Detail, "template:reporting_ro") && strings.Contains(ev.Detail, "user:pam_admin")
		}
		if strings.Contains(ev.Detail, adminPW) {
			t.Fatalf("secret in the trail: %+v", ev)
		}
	}
	if !found {
		t.Fatal("credential.create carries no template")
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	sid := h.initialize(h.botKey)
	call := func(args map[string]any) map[string]any {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": args})
		return callResult(t, out)
	}
	// The agent sees the ephemeral credential by its template, never the
	// administrative login behind it.
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "warehouse"}})
	if raw, _ := json.Marshal(callResult(t, out)); !strings.Contains(string(raw), `"username":"reporting_ro"`) || strings.Contains(string(raw), "pam_admin") {
		t.Fatalf("%s", raw)
	}
	// Two credentials: the agent names the privileges it wants, by template.
	if res := call(map[string]any{"target": "warehouse", "sql": "SELECT 1"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "several credentials") {
		t.Fatalf("%v", res)
	}
	if res := call(map[string]any{"target": "warehouse", "sql": "SELECT 1", "username": "pam_admin"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "no credential") {
		t.Fatalf("the administrative login is not the agent's to pick: %v", res)
	}
	// Refused without a connection: nothing is minted, nothing generated.
	if res := call(map[string]any{"target": "warehouse", "sql": "SELECT 1; SELECT 2", "username": "reporting_ro"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "one statement") || len(pw.all()) != 0 {
		t.Fatalf("%v %v", res, pw.all())
	}
	if res := call(map[string]any{"target": "warehouse", "sql": "SELECT pg_read_file('/etc/passwd')", "username": "reporting_ro"}); res["status"] != "failed" || len(pw.all()) != 0 {
		t.Fatalf("%v", res)
	}
	// The administrative leg cannot be reached here: refused, and neither
	// password is in what the agent gets back.
	res := call(map[string]any{"target": "warehouse", "sql": "SELECT 1", "username": "reporting_ro"})
	if raw, _ := json.Marshal(res); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "administrative") ||
		strings.Contains(string(raw), adminPW) || len(pw.all()) != 1 || strings.Contains(string(raw), pw.all()[0]) {
		t.Fatalf("%s", raw)
	}
}

// TestDBQueryEphemeral drives an ephemeral_role credential through /mcp
// against a live PostgreSQL (PAM_TEST_DATABASE_URL, a role able to create
// roles): each call runs as `pam_<call id>`, a fresh member of the template
// only, named in pg_stat_activity as `pamvmcp:bot:<call id>`, and gone after
// the call whether the statement succeeded, failed or wrote; a drop that
// cannot run is recorded and alerted while the call's result stands; no
// password, administrative or minted, appears in a result, the trail, the
// chain, an alert or the API.
func TestDBQueryEphemeral(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	su, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { su.Close(ctx) })
	const adminPW = "admin-vaulted-pw-35a"
	minted := func() []string {
		rows, err := su.Query(ctx, `SELECT r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member JOIN pg_roles tp ON tp.oid = m.roleid
			WHERE tp.rolname = 'pam35a_tpl' AND r.rolname LIKE 'pam\_%' ORDER BY 1`)
		if err != nil {
			return nil
		}
		names, _ := pgx.CollectRows(rows, pgx.RowTo[string])
		return names
	}
	heal := func() {
		_, _ = su.Exec(ctx, `ALTER ROLE pam35a_admin LOGIN`)
		for _, n := range minted() {
			id := pgx.Identifier{n}.Sanitize()
			_, _ = su.Exec(ctx, `SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = $1`, n)
			_, _ = su.Exec(ctx, `REASSIGN OWNED BY `+id+` TO pam35a_tpl`)
			_, _ = su.Exec(ctx, `DROP OWNED BY `+id)
			_, _ = su.Exec(ctx, `DROP ROLE IF EXISTS `+id)
		}
		_, _ = su.Exec(ctx, `DROP TABLE IF EXISTS pam35a_open, pam35a_closed, pam35a_made`)
		for _, r := range []string{"pam35a_tpl", "pam35a_admin"} {
			_, _ = su.Exec(ctx, `DROP OWNED BY `+r)
			_, _ = su.Exec(ctx, `DROP ROLE IF EXISTS `+r)
		}
	}
	heal()
	t.Cleanup(heal)
	for _, stmt := range []string{
		`CREATE ROLE pam35a_admin LOGIN CREATEROLE PASSWORD '` + adminPW + `'`,
		`CREATE ROLE pam35a_tpl NOLOGIN`,
		`GRANT pam35a_tpl TO pam35a_admin WITH ADMIN OPTION, INHERIT FALSE, SET FALSE`,
		`GRANT USAGE, CREATE ON SCHEMA public TO pam35a_tpl`,
		`CREATE TABLE pam35a_open (id int)`,
		`INSERT INTO pam35a_open VALUES (1), (2)`,
		`GRANT SELECT ON pam35a_open TO pam35a_tpl`,
		`CREATE TABLE pam35a_closed (secret text)`,
	} {
		if _, err := su.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	cc := su.Config()
	pw := &passwords{}
	t.Cleanup(api.SetRolePasswordForTest(pw.next))
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, ephemeralPolicy, func(o *api.Options) {
		o.DB = dbexec.Config{Timeout: 5 * time.Second, MaxRows: 100, SSLMode: "disable"}
		o.Alerts = rec
	})
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "warehouse", "kind": "postgres", "host": cc.Host, "port": int(cc.Port), "database": cc.Database}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey,
		map[string]any{"kind": "ephemeral_role", "username": "pam35a_admin", "secret": adminPW, "template": "pam35a_tpl"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	sid := h.initialize(h.botKey)
	var responses []string
	call := func(args map[string]any) map[string]any {
		args["target"] = "warehouse"
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "db_query", "arguments": args})
		raw, _ := json.Marshal(out)
		responses = append(responses, string(raw))
		return callResult(t, out)
	}
	gone := func(role string) {
		t.Helper()
		var n int
		_ = su.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname = $1`, role).Scan(&n)
		if n != 0 || len(minted()) != 0 {
			t.Fatalf("%s outlived its call (%v)", role, minted())
		}
	}

	// A read runs as the role minted for the call, named by it.
	res := call(map[string]any{"sql": "SELECT count(*) AS n, current_user AS me, current_setting('application_name') AS app FROM pam35a_open"})
	callID, _ := res["call_id"].(string)
	role := "pam_" + callID
	r, _ := res["result"].(map[string]any)
	if res["status"] != "executed" || callID == "" || r["username"] != role || r["template"] != "pam35a_tpl" || r["valid_until"] == nil {
		t.Fatalf("%v", res)
	}
	row := r["rows"].([]any)[0].([]any)
	if row[0].(float64) != 2 || row[1] != role || row[2] != "pamvmcp:bot:"+callID {
		t.Fatalf("ran as %v", row)
	}
	gone(role)

	// Outside the template: refused by the server, and the role is still dropped.
	res = call(map[string]any{"sql": "SELECT secret FROM pam35a_closed"})
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "permission denied") {
		t.Fatalf("%v", res)
	}
	gone("pam_" + res["call_id"].(string))
	res = call(map[string]any{"sql": "SELECT * FROM pam35a_nope"})
	if res["status"] != "failed" {
		t.Fatalf("%v", res)
	}
	gone("pam_" + res["call_id"].(string))

	// A write: the table outlives the role and belongs to the template.
	res = call(map[string]any{"sql": "CREATE TABLE pam35a_made (id int)", "mode": "read_write"})
	if res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	gone("pam_" + res["call_id"].(string))
	var owner string
	if err := su.QueryRow(ctx, `SELECT tableowner FROM pg_tables WHERE tablename = 'pam35a_made'`).Scan(&owner); err != nil || owner != "pam35a_tpl" {
		t.Fatalf("owner %q %v", owner, err)
	}

	// pg_stat_activity attributes a running statement to the agent and call.
	watch := func(match string) (string, string) {
		for i := 0; i < 150; i++ {
			var user, app string
			if su.QueryRow(ctx, `SELECT usename, application_name FROM pg_stat_activity WHERE application_name LIKE 'pamvmcp:bot:%' AND query LIKE $1`, match).Scan(&user, &app) == nil {
				return user, app
			}
			time.Sleep(20 * time.Millisecond)
		}
		return "", ""
	}
	done := make(chan map[string]any, 1)
	go func() { done <- call(map[string]any{"sql": "SELECT pg_sleep(1.2) AS slept"}) }()
	user, app := watch("%pg_sleep(1.2)%")
	res = <-done
	if res["status"] != "executed" || user != "pam_"+res["call_id"].(string) || app != "pamvmcp:bot:"+res["call_id"].(string) {
		t.Fatalf("pg_stat_activity %q %q for %v", user, app, res)
	}
	gone(user)

	// The drop cannot run (the administrative login is switched off while the
	// statement sleeps): the result stands, the failure is recorded under
	// system and alerted, and VALID UNTIL still bounds the leftover role.
	go func() { done <- call(map[string]any{"sql": "SELECT pg_sleep(1.5) AS stuck"}) }()
	user, _ = watch("%pg_sleep(1.5)%")
	if user == "" {
		t.Fatal("statement never seen")
	}
	if _, err := su.Exec(ctx, `ALTER ROLE pam35a_admin NOLOGIN`); err != nil {
		t.Fatal(err)
	}
	res = <-done
	if res["status"] != "executed" {
		t.Fatalf("a failed drop changed the call's outcome: %v", res)
	}
	var until time.Time
	if err := su.QueryRow(ctx, `SELECT rolvaliduntil FROM pg_roles WHERE rolname = $1`, user).Scan(&until); err != nil || time.Until(until) > 5*time.Second+dbexec.RoleSlack+2*time.Second {
		t.Fatalf("leftover %s valid until %v (%v)", user, until, err)
	}
	evs, _ := h.st.ListAudit(ctx, 0)
	var drop *store.AuditEvent
	for i := range evs {
		if evs[i].Action == store.ActionDBRoleDropFailed {
			drop = &evs[i]
		}
	}
	if drop == nil || drop.Actor != "system" || !strings.Contains(drop.Detail, "role:"+user) || !strings.Contains(drop.Detail, "call:"+res["call_id"].(string)) || !strings.Contains(drop.Detail, `agent:"bot"`) {
		t.Fatalf("drop failure not recorded: %+v", drop)
	}
	var alerted []string
	for len(rec.Events) > 0 {
		ev := <-rec.Events
		raw, _ := json.Marshal(ev)
		alerted = append(alerted, string(raw))
		if ev.Type == store.ActionDBRoleDropFailed && !strings.Contains(ev.Detail, user) {
			t.Fatalf("%+v", ev)
		}
	}
	if !strings.Contains(strings.Join(alerted, "\n"), store.ActionDBRoleDropFailed) {
		t.Fatalf("not alerted: %v", alerted)
	}
	if _, err := su.Exec(ctx, `ALTER ROLE pam35a_admin LOGIN`); err != nil {
		t.Fatal(err)
	}

	// No password, administrative or minted, anywhere it could leak.
	chain, _ := h.st.ListChain(ctx, 0)
	var credList any
	h.want(h.do("GET", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, nil, &credList), 200)
	everything := strings.Join(responses, "\n") + strings.Join(alerted, "\n")
	for _, ev := range evs {
		everything += "\n" + ev.Detail
	}
	for _, ev := range chain {
		everything += "\n" + ev.Detail
	}
	rawCreds, _ := json.Marshal(credList)
	everything += "\n" + string(rawCreds)
	secrets := append([]string{adminPW}, pw.all()...)
	if len(secrets) != 7 {
		t.Fatalf("minted %d roles", len(secrets)-1)
	}
	for _, s := range secrets {
		if strings.Contains(everything, s) {
			t.Fatalf("a password leaked: %q", s)
		}
	}
}
