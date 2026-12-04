package mssqlexec_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec/mssqltest"
)

// TestMSSQLLiveQuery runs the connector against a real SQL Server
// (PAM_TEST_MSSQL_URL): the server's parse counts statements and names their
// type, read_only runs as the reader (who cannot write even when asked
// directly), read_write commits (an UPDATE, an INSERT, a MERGE), values come
// back as an agent reads them, and the wrong password is refused by the server.
func TestMSSQLLiveQuery(t *testing.T) {
	fx := mssqltest.NewLive(t)
	admin := fx.Admin
	c := mssqlexec.Config{Timeout: 10 * time.Second, TLS: fx.TLS}
	l := mssqlexec.Leg{Host: fx.Host, Port: fx.Port, Database: fx.Database, User: fx.Login, Secret: fx.Password, ReadAs: fx.Reader, CA: fx.CA, App: "pamvmcp:live:c0ffee"}
	ctx := context.Background()
	q := func(sql string, readOnly bool) (map[string]any, error) {
		t.Helper()
		res, err := c.Query(ctx, l, sql, readOnly)
		return map[string]any{"cols": res.Columns, "rows": res.Rows, "n": res.RowCount, "trunc": res.Truncated, "cmd": res.Command}, err
	}
	count := func(where string) int { t.Helper(); return fx.Count(t, where) }

	r, err := q("SELECT id, name, amount, ref FROM dbo.pam_invoices ORDER BY id", true)
	if err != nil || r["n"] != 3 {
		t.Fatalf("%v %v", r, err)
	}
	rows := r["rows"].([][]any)
	if rows[0][0] != int64(1) || rows[0][1] != "acme" || rows[0][2] != "1250.50" || rows[0][3] != "6F9619FF-8B86-D011-B42D-00C04FC964FF" || rows[1][1] != nil || rows[1][2] != "-0.07" {
		t.Fatalf("values: %#v", rows)
	}
	// Who the statement ran as, and under which application name.
	r, err = q("SELECT USER_NAME() AS u, APP_NAME() AS app", true)
	if err != nil || r["rows"].([][]any)[0][0] != fx.Reader || r["rows"].([][]any)[0][1] != "pamvmcp:live:c0ffee" {
		t.Fatalf("read_only identity: %v %v", r, err)
	}
	r, err = q("SELECT USER_NAME() AS u", false)
	if err != nil || r["rows"].([][]any)[0][0] != fx.Login {
		t.Fatalf("read_write identity: %v %v", r, err)
	}
	// The server's parse: two statements, whatever separates them.
	for _, s := range []string{
		"SELECT 1 UPDATE dbo.pam_invoices SET name = N'x'",
		"SELECT 1; UPDATE dbo.pam_invoices SET name = N'x'",
		"SELECT 1\nDELETE FROM dbo.pam_invoices",
	} {
		if _, err := q(s, false); err == nil || !strings.Contains(err.Error(), "exactly one statement") {
			t.Fatalf("%q: %v", s, err)
		}
	}
	if count("name = N'x'") != 0 || count("1 = 1") != 3 {
		t.Fatal("a refused batch ran")
	}
	// Types the plan names, refused before they run. The server compiles a
	// showplan only for what the user may run, so a statement the user lacks
	// the permission for is refused there instead ("db plan: … denied"), also
	// before it runs: a read_only write by the reader's permissions.
	for _, tc := range []struct {
		sql      string
		readOnly bool
		want     string
	}{
		{"UPDATE dbo.pam_invoices SET name = N'x' WHERE id = 1", true, "read_only call runs a SELECT"},
		{"SELECT * INTO dbo.pam_copy FROM dbo.pam_invoices", true, "read_only call runs a SELECT"},
		{"MERGE dbo.pam_invoices AS t USING (VALUES (1, N'x')) AS s (id, name) ON t.id = s.id WHEN MATCHED THEN UPDATE SET name = s.name;", true, "read_only call runs a SELECT"},
		{"EXEC sp_who", false, "runs SELECT, SELECT INTO"},
		{"IF 1 = 1 UPDATE dbo.pam_invoices SET name = N'x'", false, "runs SELECT, SELECT INTO"},
		{"CREATE TABLE dbo.pam_copy (id int)", false, "runs SELECT, SELECT INTO"},
		{"DECLARE @x int = 1", false, ""},
		{"WAITFOR DELAY '00:00:01'", false, ""},
		{"BEGIN TRANSACTION", false, ""},
	} {
		_, err := q(tc.sql, tc.readOnly)
		if err == nil || !strings.Contains(err.Error(), tc.want) && !(strings.HasPrefix(err.Error(), "db plan: ") && strings.Contains(err.Error(), "denied")) {
			t.Fatalf("%q: %v", tc.sql, err)
		}
		t.Logf("%q refused: %v", tc.sql, err)
	}
	var copied int
	_ = admin.QueryRowContext(ctx, "SELECT COUNT(*) FROM sys.tables WHERE name = 'pam_copy'").Scan(&copied)
	if copied != 0 || count("name = N'x'") != 0 {
		t.Fatal("a refused statement ran")
	}
	// The reader cannot write even when asked directly: the server's
	// permissions, which read_only stands on.
	if _, err := admin.ExecContext(ctx, "EXECUTE AS USER = N'"+fx.Reader+"'; UPDATE dbo.pam_invoices SET name = N'x' WHERE id = 1; REVERT;"); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("the reader could write: %v", err)
	}
	_, _ = admin.ExecContext(ctx, "REVERT")
	// read_write commits.
	r, err = q("UPDATE dbo.pam_invoices SET name = N'globex' WHERE id = 2", false)
	if err != nil || r["cmd"] != "UPDATE 1" || count("name = N'globex'") != 1 {
		t.Fatalf("update: %v %v", r, err)
	}
	r, err = q("INSERT INTO dbo.pam_invoices (id, amount) VALUES (4, 1.00)", false)
	if err != nil || r["cmd"] != "INSERT 1" || count("id = 4") != 1 {
		t.Fatalf("insert: %v %v", r, err)
	}
	// A MERGE is one statement, typed MERGE by the server's plan: it updates
	// the row that matches and inserts the one that does not, and commits.
	r, err = q("MERGE dbo.pam_invoices AS t USING (VALUES (4, CAST(2.00 AS decimal(10,2))), (6, CAST(3.00 AS decimal(10,2)))) AS s (id, amount) ON t.id = s.id "+
		"WHEN MATCHED THEN UPDATE SET amount = s.amount WHEN NOT MATCHED THEN INSERT (id, amount) VALUES (s.id, s.amount);", false)
	if err != nil || r["cmd"] != "MERGE 2" || count("id = 4 AND amount = 2.00") != 1 || count("id = 6 AND amount = 3.00") != 1 {
		t.Fatalf("merge: %v %v", r, err)
	}
	// A run-time error rolls back.
	if _, err := q("INSERT INTO dbo.pam_invoices (id, amount) VALUES (5, 1.00), (5, 2.00)", false); err == nil || count("id = 5") != 0 {
		t.Fatalf("duplicate key: %v", err)
	}
	// Bounds.
	small := c
	small.MaxRows = 2
	if res, err := small.Query(ctx, l, "SELECT id FROM dbo.pam_invoices ORDER BY id", true); err != nil || res.RowCount != 2 || !res.Truncated {
		t.Fatalf("bound: %+v %v", res, err)
	}
	// The wrong password: the server refuses it.
	bad := l
	bad.Secret = "Not-The-Vaulted-One"
	if _, err := c.Query(ctx, bad, "SELECT 1", true); err == nil || !strings.Contains(err.Error(), "db auth failed") || strings.Contains(err.Error(), bad.Secret) {
		t.Fatalf("wrong password: %v", err)
	}
	// A statement past the deadline is cancelled.
	quick := c
	quick.Timeout = 2 * time.Second
	start := time.Now()
	if _, err := quick.Query(ctx, l, "SELECT COUNT(*) FROM sys.all_objects a CROSS JOIN sys.all_objects b CROSS JOIN sys.all_objects c", true); err == nil {
		t.Fatal("a long statement outlived the deadline")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
}

// TestMSSQLLiveEphemeral (Phase 60) mints a call's login on a real SQL Server
// as an administrative login holding only what minting needs: the login reads
// what its template role reads and nothing more, runs read_only with its own
// rights, cannot log in once dropped, and a second drop finds nothing to do.
func TestMSSQLLiveEphemeral(t *testing.T) {
	fx := mssqltest.NewLive(t)
	c := mssqlexec.Config{Timeout: 10 * time.Second, TLS: fx.TLS}
	ctx := context.Background()
	admin := mssqlexec.Leg{Host: fx.Host, Port: fx.Port, Database: fx.Database, User: fx.Minter, Secret: fx.MinterPassword, CA: fx.CA}
	e := mssqlexec.Ephemeral{Admin: admin, Template: fx.Template, Login: mssqlexec.LoginName("c0ffee00c0ffee00c0ffee00"), Password: mssqlexec.NewLoginPassword()}
	if err := c.CreateLogin(ctx, e); err != nil {
		t.Fatalf("minting: %v", err)
	}
	leg := admin
	leg.User, leg.Secret, leg.Minted = e.Login, e.Password, true
	res, err := c.Query(ctx, leg, "SELECT COUNT(*) AS n, USER_NAME() AS u FROM dbo.pam_invoices", true)
	if err != nil || res.Rows[0][0] != int64(3) || res.Rows[0][1] != e.Login {
		t.Fatalf("a read as the minted login: %v %v", res.Rows, err)
	}
	// The template's rights and no more: no write, even asked for one.
	if _, err := c.Query(ctx, leg, "UPDATE dbo.pam_invoices SET name = N'minted' WHERE id = 3", false); err == nil {
		t.Fatal("the minted login wrote")
	}
	if fx.Count(t, "name = N'minted'") != 0 {
		t.Fatal("a write by the minted login landed")
	}
	// Dropped once its session is gone (the server may take a moment to
	// close it), it cannot log in; a second drop is a no-op.
	var drop error
	for i := 0; i < 20; i++ {
		if drop = c.DropLogin(ctx, e); drop == nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if drop != nil {
		t.Fatalf("dropping: %v", drop)
	}
	if _, err := c.Query(ctx, leg, "SELECT 1 AS one", true); err == nil || !strings.Contains(err.Error(), "db auth failed") {
		t.Fatalf("the dropped login: %v", err)
	}
	if err := c.DropLogin(ctx, e); err != nil {
		t.Fatalf("a second drop: %v", err)
	}
	var gone bool
	if err := fx.Admin.QueryRowContext(ctx, "SELECT CASE WHEN SUSER_ID(N'"+e.Login+"') IS NULL AND DATABASE_PRINCIPAL_ID(N'"+e.Login+"') IS NULL THEN 1 ELSE 0 END").Scan(&gone); err != nil || !gone {
		t.Fatalf("the login and user are still there (%v)", err)
	}
}
