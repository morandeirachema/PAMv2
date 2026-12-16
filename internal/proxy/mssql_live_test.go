package proxy_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/microsoft/go-mssqldb" // a real TDS client, registered as "sqlserver"
	"github.com/microsoft/go-mssqldb/msdsn"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// The names this suite makes on the server, and removes.
const (
	gwLiveDB    = "pam_gateway_live"
	gwLiveLogin = "pam_gateway_login"
)

// gatewayLive is the fixture of the SQL Server gateway's live suite: a real
// SQL Server reached as its administrator, a database, and a login in it whose
// password only the vault holds.
type gatewayLive struct {
	admin    *sql.DB
	host     string
	port     int
	password string
}

// newGatewayLive connects to PAM_TEST_MSSQL_URL (the administrator of a SQL
// Server 2022: CI's mssql job, or a container) and builds the fixture, removed
// when the test ends. It skips the test when the variable is not set.
func newGatewayLive(t *testing.T) *gatewayLive {
	t.Helper()
	raw := os.Getenv("PAM_TEST_MSSQL_URL")
	if raw == "" {
		t.Skip("PAM_TEST_MSSQL_URL not set")
	}
	p, err := msdsn.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("sqlserver", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	// Upper, lower, digit and symbol, whatever the hex holds: the server's
	// password policy is off for this login, and this passes it anyway.
	fx := &gatewayLive{admin: admin, host: p.Host, port: int(p.Port), password: "Gw-" + hex.EncodeToString(b) + "-9aZ"}
	if fx.port == 0 {
		fx.port = 1433
	}
	ctx := context.Background()
	// A crashed earlier run leaves its objects behind: clear them first. The
	// login cannot be dropped while a session of it is still closing, so the
	// drop is tried for a while.
	drop := func() error {
		var last error
		for i := 0; i < 40; i++ {
			_, last = admin.ExecContext(ctx, fmt.Sprintf(
				"IF DB_ID(N'%[1]s') IS NOT NULL BEGIN ALTER DATABASE %[1]s SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE %[1]s END; "+
					"IF SUSER_ID(N'%[2]s') IS NOT NULL DROP LOGIN %[2]s", gwLiveDB, gwLiveLogin))
			if last == nil {
				return nil
			}
			time.Sleep(250 * time.Millisecond)
		}
		return last
	}
	if err := drop(); err != nil {
		t.Fatalf("clearing an earlier run: %v", err)
	}
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Errorf("removing the fixture: %v", err)
		}
	})
	for _, q := range []string{
		"CREATE DATABASE " + gwLiveDB,
		fmt.Sprintf("CREATE LOGIN %s WITH PASSWORD = N'%s', CHECK_POLICY = OFF, DEFAULT_DATABASE = %s", gwLiveLogin, fx.password, gwLiveDB),
		fmt.Sprintf("USE %s; CREATE USER %s FOR LOGIN %s; ALTER ROLE db_owner ADD MEMBER %s", gwLiveDB, gwLiveLogin, gwLiveLogin, gwLiveLogin),
	} {
		if _, err := admin.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", strings.ReplaceAll(q, fx.password, "…"), err)
		}
	}
	return fx
}

// scalar asks the administrator one value.
func (fx *gatewayLive) scalar(t *testing.T, q string) any {
	t.Helper()
	var v any
	if err := fx.admin.QueryRowContext(context.Background(), q).Scan(&v); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return v
}

// TestMSSQLGatewayLive is PAMv2's Phase 24 for the server's SQL Server
// gateway: internal/tds was proven against a stand-in written here, its codec
// pinned to bytes taken from the specification. This is the gateway between a
// real client (go-mssqldb, the driver Go programs use) and a real SQL Server
// 2022. A person signs in to the gateway with their PAM key and is logged in
// to the database with a password only the vault holds; batches, parameterised
// calls, a transaction and a result of many packets cross it intact; each
// statement is in the trail; and a statement the command rules refuse never
// reaches the server, as a batch or inside a parameterised call.
func TestMSSQLGatewayLive(t *testing.T) {
	fx := newGatewayLive(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	st, v := memstore.New(), mustVault(t)
	target := &store.Target{Name: "sql-live", Host: fx.host, Port: fx.port, OSType: "linux", Protocol: "mssql"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	cred := &store.Credential{TargetID: target.ID, Username: gwLiveLogin, SecretType: "password"}
	if err := st.CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	enc, err := v.Encrypt(ctx, fx.password, store.CredentialAAD(target.ID, cred.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCredentialSecretEnc(ctx, cred.ID, enc); err != nil {
		t.Fatal(err)
	}
	guard, err := cmdguard.New([]string{`(?i)drop\s+database`})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	serve := func(cfg proxy.MSSQLConfig) (host string, port int) {
		t.Helper()
		cfg.RecordingDir, cfg.DialTimeout, cfg.CommandGuard = t.TempDir(), 20*time.Second, guard
		mx, err := proxy.NewMSSQL(st, v, resolver, cfg)
		if err != nil {
			t.Fatal(err)
		}
		h, p, _ := net.SplitHostPort(serveMSSQLProxy(t, mx))
		n, _ := strconv.Atoi(p)
		return h, n
	}
	// through opens a client at the gateway as the vaulted account's name at
	// the target, with key as the password: never the database's.
	through := func(host string, port int, key, encrypt string) *sql.DB {
		t.Helper()
		db, err := sql.Open("sqlserver", fmt.Sprintf(
			"server=%s;port=%d;user id=%s@sql-live;password=%s;database=%s;encrypt=%s;TrustServerCertificate=true;app name=pam-gateway-live;dial timeout=20;connection timeout=60",
			host, port, gwLiveLogin, key, gwLiveDB, encrypt))
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1) // one session: what the trail and the refusal are checked on
		t.Cleanup(func() { db.Close() })
		return db
	}

	// The server takes the vaulted password and not the person's key: so a
	// session that opens with the key alone was logged in by the gateway.
	direct, err := sql.Open("sqlserver", fmt.Sprintf("server=%s;port=%d;user id=%s;password=%s;database=%s;encrypt=true;TrustServerCertificate=true",
		fx.host, fx.port, gwLiveLogin, proxyAPIKey, gwLiveDB))
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	if err := direct.PingContext(ctx); err == nil {
		t.Fatal("the SQL Server accepted the person's PAM key as the login's password")
	}

	// The gateway as a deployment runs it: TLS on the person's leg.
	host, port := serve(proxy.MSSQLConfig{ClientTLS: &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}, MinVersion: tls.VersionTLS12}})
	db := through(host, port, proxyAPIKey, "true")
	var login, app, database string
	if err := db.QueryRowContext(ctx, "SELECT SUSER_SNAME(), APP_NAME(), DB_NAME()").Scan(&login, &app, &database); err != nil {
		t.Fatalf("a session through the gateway: %v", err)
	}
	if login != gwLiveLogin || app != "pam-gateway-live" || database != gwLiveDB {
		t.Fatalf("the session is %q, application %q, in %q", login, app, database)
	}
	var n int
	if err := db.QueryRowContext(ctx, "SELECT 40 + 2").Scan(&n); err != nil || n != 42 {
		t.Fatalf("a batch: %d %v", n, err)
	}
	// A parameterised call: the driver sends it as sp_executesql.
	if err := db.QueryRowContext(ctx, "SELECT @p1 + 1", 41).Scan(&n); err != nil || n != 42 {
		t.Fatalf("a parameterised call: %d %v", n, err)
	}
	var text string
	if err := db.QueryRowContext(ctx, "SELECT @p1", "añb – ☃ 雪").Scan(&text); err != nil || text != "añb – ☃ 雪" {
		t.Fatalf("text through the gateway: %q %v", text, err)
	}
	// A result of many packets arrives whole.
	rows, err := db.QueryContext(ctx, "SELECT TOP 5000 a.name, REPLICATE(N'x', 200) FROM sys.all_objects a CROSS JOIN sys.all_objects b")
	if err != nil {
		t.Fatalf("a large result: %v", err)
	}
	got := 0
	for rows.Next() {
		var name, pad string
		if err := rows.Scan(&name, &pad); err != nil || len(pad) != 200 {
			t.Fatalf("row %d of a large result: %q %v", got, pad, err)
		}
		got++
	}
	if err := rows.Err(); err != nil || got != 5000 {
		t.Fatalf("a large result: %d rows, %v", got, err)
	}
	rows.Close()
	// A transaction, which the driver opens with a transaction-manager
	// request and not a statement: written, read inside it, rolled back.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("beginning a transaction: %v", err)
	}
	if _, err := tx.ExecContext(ctx, "CREATE TABLE dbo.gw_notes (id INT PRIMARY KEY, note NVARCHAR(100))"); err != nil {
		t.Fatalf("in the transaction: %v", err)
	}
	for i := 1; i <= 3; i++ {
		if _, err := tx.ExecContext(ctx, "INSERT INTO dbo.gw_notes (id, note) VALUES (@p1, @p2)", i, fmt.Sprintf("note %d", i)); err != nil {
			t.Fatalf("in the transaction: %v", err)
		}
	}
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM dbo.gw_notes").Scan(&n); err != nil || n != 3 {
		t.Fatalf("reading inside the transaction: %d %v", n, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("rolling back: %v", err)
	}
	if v := fx.scalar(t, "SELECT OBJECT_ID(N'"+gwLiveDB+".dbo.gw_notes')"); v != nil {
		t.Fatalf("a rolled-back table exists: %v", v)
	}
	// The server's own error reaches the client as the server wrote it.
	if err := db.QueryRowContext(ctx, "SELECT 1/0").Scan(&n); err == nil || !strings.Contains(err.Error(), "Divide by zero") {
		t.Fatalf("the server's error through the gateway: %v", err)
	}

	// A statement the command rules refuse: as a batch, and inside a
	// parameterised call. The database is still there, and so is the session.
	for name, exec := range map[string]func() error{
		"a batch": func() error { _, err := db.ExecContext(ctx, "DROP DATABASE "+gwLiveDB); return err },
		"a parameterised call": func() error {
			_, err := db.ExecContext(ctx, "IF @p1 = 1 DROP DATABASE "+gwLiveDB, 1)
			return err
		},
	} {
		if err := exec(); err == nil || !strings.Contains(err.Error(), "blocked by policy") {
			t.Fatalf("a refused statement as %s: %v", name, err)
		}
	}
	if v := fx.scalar(t, "SELECT DB_ID(N'"+gwLiveDB+"')"); v == nil {
		t.Fatal("a statement the rules refused reached the server: the database is gone")
	}
	if err := db.QueryRowContext(ctx, "SELECT 7").Scan(&n); err != nil || n != 7 {
		t.Fatalf("the session after a refusal: %d %v", n, err)
	}
	db.Close()

	// A wrong key opens nothing.
	if err := through(host, port, "not-the-pam-key", "true").PingContext(ctx); err == nil {
		t.Fatal("a wrong PAM key opened a session")
	}

	// The trail: the session with the account it ran as, each statement, the
	// refusals, and its end.
	waitForAuditDetail(t, st, "db.session.end", "target:sql-live via:mssql")
	events, err := st.ListAudit(ctx, 500)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"the session's start":   "db.session.start|cred_user:" + gwLiveLogin + " via:mssql",
		"a batch":               "db.query|SELECT 40 + 2",
		"a parameterised call":  "db.query|SELECT @p1 + 1",
		"a statement in a tx":   "db.query|INSERT INTO dbo.gw_notes",
		"the refused statement": "command.blocked|via:mssql",
	}
	for name, w := range want {
		action, needle, _ := strings.Cut(w, "|")
		found := false
		for _, e := range events {
			if e.Action == action && strings.Contains(e.Detail, needle) {
				found = true
			}
		}
		if !found {
			var have []string
			for _, e := range events {
				have = append(have, e.Action+" "+e.Detail)
			}
			t.Fatalf("%s is not in the trail (%s with %q); the trail:\n%s", name, action, needle, strings.Join(have, "\n"))
		}
	}
	for _, e := range events {
		if strings.Contains(e.Detail, fx.password) {
			t.Fatalf("the vaulted password is in the trail: %s", e.Action)
		}
	}

	// The gateway with no certificate, for a client that asks for none.
	host, port = serve(proxy.MSSQLConfig{})
	plain := through(host, port, proxyAPIKey, "disable")
	if err := plain.QueryRowContext(ctx, "SELECT SUSER_SNAME()").Scan(&login); err != nil || login != gwLiveLogin {
		t.Fatalf("a session with no TLS on the person's leg: %q %v", login, err)
	}
}
