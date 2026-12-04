package dbexec

import (
	"context"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestEphemeralNames(t *testing.T) {
	if got := RoleName("0123456789abcdef01234567"); got != "pam_0123456789abcdef01234567" {
		t.Fatal(got)
	}
	for _, odd := range []string{"", "NOT-HEX", `x"; DROP ROLE admin; --`} {
		if got := RoleName(odd); !strings.HasPrefix(got, "pam_") || len(got) != 28 || !ValidRoleName(got) {
			t.Fatalf("%q -> %q", odd, got)
		}
	}
	if a, b := RoleName(""), RoleName(""); a == b {
		t.Fatal("random role names repeat")
	}
	// The call id, the join key, survives the server's 63-byte cut.
	call := "0123456789abcdef01234567"
	long := AppName(strings.Repeat("a", 63), call)
	if len(long) > 63 || !strings.HasSuffix(long, ":"+call) || !strings.HasPrefix(long, "pamvmcp:aaa") {
		t.Fatalf("%q (%d)", long, len(long))
	}
	if got := AppName("bot", call); got != "pamvmcp:bot:"+call {
		t.Fatal(got)
	}
	for _, ok := range []string{"reporting_ro", "Etl_Writer", "_t"} {
		if !ValidTemplate(ok) {
			t.Fatalf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "pg_read_server_files", "PG_EXECUTE_SERVER_PROGRAM", "a b", `x"y`, "a;b", "1abc", strings.Repeat("a", 64)} {
		if ValidTemplate(bad) {
			t.Fatalf("%q accepted", bad)
		}
	}
	// Two passwords never repeat and need no quoting.
	p1, p2 := NewRolePassword(), NewRolePassword()
	if p1 == p2 || len(p1) != 64 || strings.Trim(p1, "0123456789abcdef") != "" {
		t.Fatal(p1, p2)
	}
	v, err := ScramVerifier(p1)
	if err != nil {
		t.Fatal(err)
	}
	head, keys, ok := strings.Cut(v, "$")
	if !ok || head != "SCRAM-SHA-256" || strings.Contains(v, p1) || strings.ContainsAny(v, "'\\") {
		t.Fatal(v)
	}
	iterSalt, storedServer, _ := strings.Cut(keys, "$")
	iter, salt, _ := strings.Cut(iterSalt, ":")
	stored, server, _ := strings.Cut(storedServer, ":")
	for want, s := range map[int]string{16: salt, 32: stored} {
		if b, err := base64.StdEncoding.DecodeString(s); err != nil || len(b) != want {
			t.Fatalf("%q: %v", s, err)
		}
	}
	if b, err := base64.StdEncoding.DecodeString(server); iter != "4096" || err != nil || len(b) != 32 {
		t.Fatal(v)
	}
	if again, _ := ScramVerifier(p1); again == v {
		t.Fatal("verifier salt repeats")
	}
	// A bad name is refused before any connection is attempted.
	c := Config{Timeout: time.Second, SSLMode: "disable"}
	e := Ephemeral{Admin: Leg{Host: "127.0.0.1", Port: 1, Database: "x", User: "a", Secret: "s"}, Template: "pg_monitor", Role: RoleName(""), Password: p1}
	if _, err := c.CreateRole(context.Background(), e); err == nil || !strings.Contains(err.Error(), "invalid role name") {
		t.Fatalf("pg_ template: %v", err)
	}
	e.Template, e.Role = "reporting", "admin"
	if err := c.DropRole(context.Background(), e); err == nil || !strings.Contains(err.Error(), "invalid role name") {
		t.Fatalf("a role outside pam_: %v", err)
	}
}

// TestQueryJITEphemeral runs against a live PostgreSQL named by
// PAM_TEST_DATABASE_URL (a role able to create roles). It sets up what an
// operator would (an administrative role holding CREATEROLE and ADMIN on a
// NOLOGIN template, a table the template may read and one it may not) and
// proves Phase 35 on the server itself: the minted role is a LOGIN member of
// the template and nothing else, with one connection, a VALID UNTIL inside the
// call's window and a SCRAM verifier (never the password) on record; it reads
// what the template reads and nothing more; pg_stat_activity names the agent
// and the call; dropping it ends its sessions, hands what it created to the
// template and leaves no role; a failed creation leaves nothing.
func TestQueryJITEphemeral(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	su, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	// Registered first so it runs last (t.Cleanup is LIFO).
	t.Cleanup(func() { su.Close(ctx) })
	const adminPW = "admin-vaulted-pw-35d"
	heal := func() {
		dropMinted(ctx, t, su, "pam35d_tpl")
		_, _ = su.Exec(ctx, `DROP TABLE IF EXISTS pam35d_open, pam35d_closed, pam35d_made`)
		for _, r := range []string{"pam35d_tpl", "pam35d_admin"} {
			_, _ = su.Exec(ctx, `DROP OWNED BY `+r)
			_, _ = su.Exec(ctx, `DROP ROLE IF EXISTS `+r)
		}
	}
	heal()
	t.Cleanup(heal)
	for _, stmt := range []string{
		`CREATE ROLE pam35d_admin LOGIN CREATEROLE PASSWORD '` + adminPW + `'`,
		`CREATE ROLE pam35d_tpl NOLOGIN`,
		`GRANT pam35d_tpl TO pam35d_admin WITH ADMIN OPTION, INHERIT FALSE, SET FALSE`,
		`GRANT USAGE, CREATE ON SCHEMA public TO pam35d_tpl`,
		`CREATE TABLE pam35d_open (id int)`,
		`INSERT INTO pam35d_open VALUES (1), (2), (3)`,
		`GRANT SELECT ON pam35d_open TO pam35d_tpl`,
		`CREATE TABLE pam35d_closed (secret text)`,
		`INSERT INTO pam35d_closed VALUES ('nope')`,
	} {
		if _, err := su.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	cc := su.Config()
	c := Config{Timeout: 5 * time.Second, SSLMode: "disable"}
	admin := Leg{Host: cc.Host, Port: int(cc.Port), Database: cc.Database, User: "pam35d_admin", Secret: adminPW}
	mint := func(call string) Ephemeral {
		return Ephemeral{Admin: admin, Template: "pam35d_tpl", Role: RoleName(call), Password: NewRolePassword()}
	}
	as := func(e Ephemeral, app string) Leg {
		l := admin
		l.User, l.Secret, l.App = e.Role, e.Password, app
		return l
	}
	exists := func(role string) bool {
		var n int
		_ = su.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname = $1`, role).Scan(&n)
		return n == 1
	}
	// With CONNECTION LIMIT 1, a second login must wait for the first backend
	// to be gone (a call logs in once; this test logs in several times).
	settle := func(role string) {
		for i := 0; i < 100; i++ {
			var n int
			_ = su.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename = $1`, role).Scan(&n)
			if n == 0 {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s still connected", role)
	}

	e := mint("d35000000000000000000001")
	before := time.Now()
	until, err := c.CreateRole(ctx, e)
	if err != nil {
		t.Fatal(err)
	}
	if until.Before(before.Add(c.timeout()+RoleSlack-5*time.Second)) || until.After(time.Now().Add(c.timeout()+RoleSlack+5*time.Second)) {
		t.Fatalf("valid until %v", until)
	}
	var login, inherit bool
	var connLimit int
	var validUntil time.Time
	var secret string
	if err := su.QueryRow(ctx, `SELECT rolcanlogin, rolinherit, rolconnlimit, rolvaliduntil, rolpassword FROM pg_authid WHERE rolname = $1`, e.Role).
		Scan(&login, &inherit, &connLimit, &validUntil, &secret); err != nil {
		t.Fatal(err)
	}
	if !login || !inherit || connLimit != 1 || !validUntil.Equal(until) || !strings.HasPrefix(secret, "SCRAM-SHA-256$4096:") || strings.Contains(secret, e.Password) {
		t.Fatalf("login:%v inherit:%v limit:%d until:%v secret:%q", login, inherit, connLimit, validUntil, secret)
	}
	var memberOf []string
	if err := su.QueryRow(ctx, `SELECT array_agg(t.rolname::text ORDER BY t.rolname) FROM pg_auth_members m JOIN pg_roles t ON t.oid = m.roleid
		WHERE m.member = (SELECT oid FROM pg_roles WHERE rolname = $1)`, e.Role).Scan(&memberOf); err != nil {
		t.Fatal(err)
	}
	if len(memberOf) != 1 || memberOf[0] != "pam35d_tpl" {
		t.Fatalf("member of %v", memberOf)
	}

	// It reads what the template reads, and nothing more.
	res, err := c.QueryLeg(ctx, as(e, ""), "SELECT count(*) AS n, current_user AS me FROM pam35d_open", true)
	if err != nil || res.Rows[0][0] != int64(3) || res.Rows[0][1] != e.Role {
		t.Fatalf("%+v %v", res, err)
	}
	settle(e.Role)
	if _, err := c.QueryLeg(ctx, as(e, ""), "SELECT secret FROM pam35d_closed", true); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("outside the template: %v", err)
	}
	settle(e.Role)
	// The verifier on record matches the password and nothing else.
	wrong := as(e, "")
	wrong.Secret = "not-the-password"
	if _, err := c.QueryLeg(ctx, wrong, "SELECT 1", true); err == nil || !strings.Contains(err.Error(), "auth failed") {
		t.Fatalf("wrong password: %v", err)
	}

	// pg_stat_activity names the agent and the call while the statement runs.
	settle(e.Role)
	app := AppName("bot35", "d35000000000000000000001")
	done := make(chan error, 1)
	go func() {
		_, err := c.QueryLeg(ctx, as(e, app), "SELECT pg_sleep(1.5)", true)
		done <- err
	}()
	seen := false
	for i := 0; i < 100 && !seen; i++ {
		var n int
		_ = su.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE usename = $1 AND application_name = $2 AND query LIKE '%pg_sleep%'`, e.Role, app).Scan(&n)
		seen = n == 1
		time.Sleep(20 * time.Millisecond)
	}
	if err := <-done; err != nil || !seen {
		t.Fatalf("attribution in pg_stat_activity: seen=%v err=%v", seen, err)
	}

	// read_write: what the role created belongs to the template once it is gone.
	settle(e.Role)
	if res, err := c.QueryLeg(ctx, as(e, ""), "CREATE TABLE pam35d_made (id int)", false); err != nil || res.Command != "CREATE TABLE" {
		t.Fatalf("%+v %v", res, err)
	}
	// A session left behind is ended by the drop, which then succeeds.
	settle(e.Role)
	lcfg, _ := pgx.ParseConfig(url)
	lcfg.User, lcfg.Password = e.Role, e.Password
	lingering, err := pgx.ConnectConfig(ctx, lcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer lingering.Close(ctx)
	if err := c.DropRole(ctx, e); err != nil {
		t.Fatal(err)
	}
	if exists(e.Role) {
		t.Fatal("role survived the drop")
	}
	if _, err := lingering.Exec(ctx, "SELECT 1"); err == nil {
		t.Fatal("a session of the dropped role still runs")
	}
	var owner string
	if err := su.QueryRow(ctx, `SELECT tableowner FROM pg_tables WHERE tablename = 'pam35d_made'`).Scan(&owner); err != nil || owner != "pam35d_tpl" {
		t.Fatalf("owner %q %v", owner, err)
	}
	// A dropped role cannot log in again.
	if _, err := c.QueryLeg(ctx, as(e, ""), "SELECT 1", true); err == nil {
		t.Fatal("a dropped role logged in")
	}

	// A creation that fails leaves no role: an unknown template, a template
	// the administrative role holds no ADMIN on, a wrong administrative password.
	bad := mint("d35000000000000000000002")
	bad.Template = "pam35d_missing"
	if _, err := c.CreateRole(ctx, bad); err == nil || exists(bad.Role) || strings.Contains(err.Error(), bad.Password) {
		t.Fatalf("unknown template: %v", err)
	}
	if _, err := su.Exec(ctx, `CREATE ROLE pam35d_other NOLOGIN`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = su.Exec(ctx, `DROP ROLE IF EXISTS pam35d_other`) }()
	bad.Template = "pam35d_other"
	if _, err := c.CreateRole(ctx, bad); err == nil || exists(bad.Role) {
		t.Fatalf("template without ADMIN: %v", err)
	}
	bad.Template = "pam35d_tpl"
	bad.Admin.Secret = "wrong-admin-password"
	if _, err := c.CreateRole(ctx, bad); err == nil || exists(bad.Role) || !strings.Contains(err.Error(), "administrative") || strings.Contains(err.Error(), "wrong-admin-password") {
		t.Fatalf("wrong admin password: %v", err)
	}
	// Dropping a role that is already gone is an error the caller records.
	if err := c.DropRole(ctx, e); err == nil {
		t.Fatal("drop of a missing role reported success")
	}
}

// dropMinted removes roles minted into template by an earlier, crashed run.
func dropMinted(ctx context.Context, t *testing.T, su *pgx.Conn, template string) {
	t.Helper()
	rows, err := su.Query(ctx, `SELECT r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member JOIN pg_roles tp ON tp.oid = m.roleid
		WHERE tp.rolname = $1 AND r.rolname LIKE 'pam\_%'`, template)
	if err != nil {
		return
	}
	names, _ := pgx.CollectRows(rows, pgx.RowTo[string])
	for _, n := range names {
		id := pgx.Identifier{n}.Sanitize()
		_, _ = su.Exec(ctx, `SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = $1`, n)
		_, _ = su.Exec(ctx, `REASSIGN OWNED BY `+id+` TO `+pgx.Identifier{template}.Sanitize())
		_, _ = su.Exec(ctx, `DROP OWNED BY `+id)
		_, _ = su.Exec(ctx, `DROP ROLE IF EXISTS `+id)
	}
}
