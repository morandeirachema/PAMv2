package mssqlexec_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mssqlexec/mssqltest"
)

const (
	login    = "pam_login"
	password = "Vaulted-Mssql-Pa55!"
	reader   = "pam_reader"
)

func leg(srv *mssqltest.Server) mssqlexec.Leg {
	return mssqlexec.Leg{Host: srv.Host(), Port: srv.Port(), Database: "billing", User: login, Secret: password, ReadAs: reader, CA: srv.CA(), App: "pamvmcp:bot:c0ffee"}
}

func newServer(t *testing.T) *mssqltest.Server {
	srv := mssqltest.New(t, login, password)
	srv.AddUser(reader)
	return srv
}

// TestPrecheck: what needs no connection is refused before one is made.
func TestPrecheck(t *testing.T) {
	for _, sql := range []string{
		"SELECT * FROM OPENROWSET(BULK 'C:\\secrets.txt', SINGLE_CLOB) AS x",
		"select * from opendatasource('SQLNCLI', 'Data Source=other').db.dbo.t",
		"SELECT * FROM OpenQuery(LINKED, 'select 1')",
		"BULK INSERT dbo.t FROM 'C:\\x.csv'",
		"SELECT * FROM sys.fn_get_audit_file('C:\\audit\\*', default, default)",
		"SELECT * FROM fn_xe_file_target_read_file('x', null, null, null)",
		"SELECT * FROM fn_trace_gettable('C:\\t.trc', default)",
		"EXEC master..xp_cmdshell 'whoami'",
		"exec xp_dirtree 'C:\\'",
		"EXEC sp_OACreate 'WScript.Shell', @o OUT",
		"EXEC sp_configure 'show advanced options', 1",
		"RECONFIGURE",
		"EXECUTE AS LOGIN = 'sa'",
		"EXEC AS USER = 'dbo'",
		"SETUSER 'dbo'",
		"REVERT",
		"EXEC sp_execute_external_script @language = N'Python', @script = N'import os'",
		"EXEC sp_addlinkedserver 'evil'",
		"CREATE ASSEMBLY x FROM 0x4D5A",
	} {
		if err := mssqlexec.Precheck(sql); !errors.Is(err, mssqlexec.ErrEscapeHatch) {
			t.Fatalf("%q: %v", sql, err)
		}
	}
	for _, sql := range []string{"", "   \n", "SELECT 1\x00", "SELECT 1\x1b"} {
		if err := mssqlexec.Precheck(sql); err == nil {
			t.Fatalf("%q accepted", sql)
		}
	}
	for _, sql := range []string{"SELECT id, name FROM dbo.t WHERE note = N'open'", "UPDATE dbo.t SET n = 1\r\n\tWHERE id = 2", "WITH x AS (SELECT 1 AS a) SELECT a FROM x"} {
		if err := mssqlexec.Precheck(sql); err != nil {
			t.Fatalf("%q: %v", sql, err)
		}
	}
}

// TestParsePlan: only the top level of the server's plan counts, and a
// document that is not a showplan is an error, never zero statements.
func TestParsePlan(t *testing.T) {
	const ns = `xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"`
	wrap := func(stmts string) string {
		return `<ShowPlanXML ` + ns + ` Version="1.564"><BatchSequence><Batch><Statements>` + stmts + `</Statements></Batch></BatchSequence></ShowPlanXML>`
	}
	one := `<StmtSimple StatementText="SELECT 1" StatementType="SELECT"><QueryPlan><RelOp NodeId="0"/></QueryPlan></StmtSimple>`
	got, err := mssqlexec.ParsePlan(wrap(one))
	if err != nil || len(got) != 1 || got[0] != (mssqlexec.PlanStatement{Element: "StmtSimple", Type: "SELECT"}) {
		t.Fatalf("%v %v", got, err)
	}
	// SQL Server's own declaration, as a .sqlplan carries it.
	if got, err := mssqlexec.ParsePlan(`<?xml version="1.0" encoding="utf-16"?>` + wrap(one)); err != nil || len(got) != 1 {
		t.Fatalf("utf-16 declaration: %v %v", got, err)
	}
	two := one + `<StmtSimple StatementType="update"/>`
	if got, _ := mssqlexec.ParsePlan(wrap(two)); len(got) != 2 || got[1].Type != "UPDATE" {
		t.Fatalf("two: %v", got)
	}
	// An IF around an UPDATE is one statement, a StmtCond: what is nested
	// in it is not top level.
	cond := `<StmtCond StatementType="COND"><Condition/><Then><Statements><StmtSimple StatementType="UPDATE"/></Statements></Then></StmtCond>`
	if got, _ := mssqlexec.ParsePlan(wrap(cond)); len(got) != 1 || got[0].Element != "StmtCond" {
		t.Fatalf("cond: %v", got)
	}
	for name, doc := range map[string]string{
		"empty":      "",
		"other root": `<Plan ` + ns + `/>`,
		"no ns":      `<ShowPlanXML><BatchSequence><Batch><Statements>` + one + `</Statements></Batch></BatchSequence></ShowPlanXML>`,
		"doctype":    `<!DOCTYPE x [<!ENTITY e "SELECT">]>` + wrap(one),
		"two roots":  wrap(one) + wrap(one),
		"broken":     wrap(one)[:60],
		"encoding":   `<?xml version="1.0" encoding="ebcdic"?>` + wrap(one),
	} {
		if got, err := mssqlexec.ParsePlan(doc); err == nil {
			t.Fatalf("%s: accepted %v", name, got)
		}
	}
}

// TestCheckPlan: exactly one statement, of a type the mode runs.
func TestCheckPlan(t *testing.T) {
	s := func(typ string) mssqlexec.PlanStatement {
		return mssqlexec.PlanStatement{Element: "StmtSimple", Type: typ}
	}
	for _, typ := range []string{"SELECT", "SELECT WITHOUT QUERY"} {
		if got, err := mssqlexec.CheckPlan([]mssqlexec.PlanStatement{s(typ)}, true); err != nil || got != typ {
			t.Fatalf("read %s: %v", typ, err)
		}
	}
	for _, typ := range []string{"SELECT", "SELECT WITHOUT QUERY", "SELECT INTO", "INSERT", "UPDATE", "DELETE", "MERGE"} {
		if got, err := mssqlexec.CheckPlan([]mssqlexec.PlanStatement{s(typ)}, false); err != nil || got != typ {
			t.Fatalf("write %s: %v", typ, err)
		}
		if typ != "SELECT" && typ != "SELECT WITHOUT QUERY" {
			if _, err := mssqlexec.CheckPlan([]mssqlexec.PlanStatement{s(typ)}, true); err == nil || !strings.Contains(err.Error(), "read_only") {
				t.Fatalf("read_only %s: %v", typ, err)
			}
		}
	}
	for _, typ := range []string{"EXECUTE PROC", "ASSIGN", "CREATE TABLE", "DROP TABLE", "BEGIN TRANSACTION", "WAITFOR", "USE DATABASE", ""} {
		if _, err := mssqlexec.CheckPlan([]mssqlexec.PlanStatement{s(typ)}, false); err == nil {
			t.Fatalf("%q accepted", typ)
		}
	}
	if _, err := mssqlexec.CheckPlan([]mssqlexec.PlanStatement{{Element: "StmtCond", Type: "SELECT"}}, false); err == nil {
		t.Fatal("StmtCond accepted")
	}
	if _, err := mssqlexec.CheckPlan(nil, true); err == nil {
		t.Fatal("no statement accepted")
	}
	if _, err := mssqlexec.CheckPlan([]mssqlexec.PlanStatement{s("SELECT"), s("SELECT")}, true); err == nil || !strings.Contains(err.Error(), "found 2") {
		t.Fatalf("two: %v", err)
	}
}

// TestValidators: the shapes the API checks before a target or credential is
// stored.
func TestValidators(t *testing.T) {
	for _, h := range []string{"sql-01", "sql-01.corp.example", "10.0.0.5", "::1"} {
		if !mssqlexec.ValidHost(h) {
			t.Fatalf("host %q refused", h)
		}
	}
	for _, h := range []string{"", "sql\\INST", "sql:1433", "sql/x", "a b", "-sql", "sql.", strings.Repeat("a", 64)} {
		if mssqlexec.ValidHost(h) {
			t.Fatalf("host %q accepted", h)
		}
	}
	for _, u := range []string{"pam_login", "svc.broker", "Löwe"} {
		if !mssqlexec.ValidLogin(u) {
			t.Fatalf("login %q refused", u)
		}
	}
	for _, u := range []string{"", "CORP\\svc", "a\nb", strings.Repeat("a", 129)} {
		if mssqlexec.ValidLogin(u) {
			t.Fatalf("login %q accepted", u)
		}
	}
	for _, u := range []string{"pam_reader", "Reader2"} {
		if !mssqlexec.ValidReadAs(u) {
			t.Fatalf("read-as %q refused", u)
		}
	}
	for _, u := range []string{"", "dbo", "DBO", "guest", "sys", "INFORMATION_SCHEMA", "a'b", "a b", "1reader", "x]y"} {
		if mssqlexec.ValidReadAs(u) {
			t.Fatalf("read-as %q accepted", u)
		}
	}
	for _, m := range []string{"verify", "strict", "require"} {
		if !mssqlexec.ValidTLSMode(m) {
			t.Fatal(m)
		}
	}
	for _, m := range []string{"", "disable", "false", "VERIFY"} {
		if mssqlexec.ValidTLSMode(m) {
			t.Fatal(m)
		}
	}
	if mssqlexec.ValidateCA(nil) != nil || mssqlexec.ValidateCA([]byte("not pem")) == nil {
		t.Fatal("ValidateCA")
	}
}

// TestQuery drives the connector against the in-process server: the vaulted
// login over TLS, the order of what is sent (the session, the reader, the
// plan, then the statement in a transaction rolled back or committed), the
// values as an agent reads them, the bounds, and refusals that leave the
// statement unrun.
func TestQuery(t *testing.T) {
	srv := newServer(t)
	cols := []mssqltest.Column{{Name: "id", Type: "int"}, {Name: "name", Type: "nvarchar"}, {Name: "amount", Type: "decimal", Scale: 2},
		{Name: "ref", Type: "uniqueidentifier"}, {Name: "blob", Type: "varbinary"}}
	srv.SetScript("SELECT id, name, amount, ref, blob FROM dbo.invoices", mssqltest.Script{Columns: cols, Rows: [][]any{
		{1, "acme", "1250.50", "6F9619FF-8B86-D011-B42D-00C04FC964FF", []byte{0xde, 0xad}},
		{2, nil, "-0.07", nil, nil},
	}})
	ctx := context.Background()
	c := mssqlexec.Config{Timeout: 5 * time.Second}

	res, err := c.Query(ctx, leg(srv), "SELECT id, name, amount, ref, blob FROM dbo.invoices", true)
	if err != nil {
		t.Fatal(err)
	}
	if res.RowCount != 2 || res.Truncated || strings.Join(res.Columns, ",") != "id,name,amount,ref,blob" || res.Command != "" {
		t.Fatalf("%+v", res)
	}
	r0, r1 := res.Rows[0], res.Rows[1]
	if r0[0] != int64(1) || r0[1] != "acme" || r0[2] != "1250.50" || r0[3] != "6F9619FF-8B86-D011-B42D-00C04FC964FF" || string(r0[4].([]byte)) != "\xde\xad" {
		t.Fatalf("row 0: %#v", r0)
	}
	if r1[1] != nil || r1[2] != "-0.07" || r1[3] != nil || r1[4] != nil {
		t.Fatalf("row 1: %#v", r1)
	}
	conns := srv.Conns()
	if len(conns) != 1 {
		t.Fatalf("%d connections", len(conns))
	}
	cn := conns[0]
	if cn.TLS < 0x0303 || !cn.LoggedIn || cn.Login.User != login || !cn.Login.PasswordOK || cn.Login.Database != "billing" ||
		cn.Login.App != "pamvmcp:bot:c0ffee" || !cn.Login.ReadOnlyIntent || cn.RunAs != reader {
		t.Fatalf("connection: %+v", cn)
	}
	want := []string{
		"SET XACT_ABORT ON; SET NOCOUNT OFF; SET IMPLICIT_TRANSACTIONS OFF; SET DEADLOCK_PRIORITY LOW; SET LOCK_TIMEOUT 5000; EXECUTE AS USER = N'pam_reader' WITH NO REVERT;",
		"SET SHOWPLAN_XML ON",
		"\nSELECT id, name, amount, ref, blob FROM dbo.invoices",
		"SET SHOWPLAN_XML OFF",
		"BEGIN TRANSACTION",
		"\nSELECT id, name, amount, ref, blob FROM dbo.invoices",
		"IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION",
	}
	if strings.Join(cn.Batches, "|") != strings.Join(want, "|") {
		t.Fatalf("batches:\n%q\nwant\n%q", cn.Batches, want)
	}

	// read_write: the login's own privileges, no read-only intent, committed;
	// a write reports its row count.
	srv.SetScript("UPDATE dbo.invoices SET name = N'x' WHERE id = 2", mssqltest.Script{RowCount: 1})
	res, err = c.Query(ctx, leg(srv), "UPDATE dbo.invoices SET name = N'x' WHERE id = 2", false)
	if err != nil || res.Command != "UPDATE 1" || res.Columns != nil {
		t.Fatalf("%+v %v", res, err)
	}
	cn = srv.Conns()[1]
	if cn.Login.ReadOnlyIntent || cn.RunAs != "" || strings.Contains(cn.Batches[0], "EXECUTE AS") || cn.Batches[len(cn.Batches)-1] != "COMMIT TRANSACTION" || len(cn.Batches) != 7 {
		t.Fatalf("read_write connection: %+v", cn)
	}

	// A SELECT that reads no table: the plan says SELECT WITHOUT QUERY, and
	// it answers rows like any SELECT, in read_only as the reader.
	srv.SetScript("SELECT USER_NAME() AS u", mssqltest.Script{Columns: []mssqltest.Column{{Name: "u", Type: "nvarchar"}}, Rows: [][]any{{reader}}})
	res, err = c.Query(ctx, leg(srv), "SELECT USER_NAME() AS u", true)
	if err != nil || res.RowCount != 1 || res.Command != "" || res.Rows[0][0] != reader {
		t.Fatalf("table-less select: %+v %v", res, err)
	}
	cn = srv.Conns()[2]
	if cn.RunAs != reader || cn.Batches[len(cn.Batches)-1] != "IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION" {
		t.Fatalf("table-less select connection: %+v", cn)
	}

	// Refusals after the plan: the statement is compiled once and never run,
	// and no transaction is begun.
	refuse := func(sql string, sc mssqltest.Script, readOnly bool, want string) {
		t.Helper()
		srv.SetScript(sql, sc)
		n := len(srv.Conns())
		_, err := c.Query(ctx, leg(srv), sql, readOnly)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%q: %v", sql, err)
		}
		cn := srv.Conns()[n]
		runs := 0
		for _, b := range cn.Batches {
			if strings.TrimSpace(b) == strings.TrimSpace(sql) {
				runs++
			}
			if b == "BEGIN TRANSACTION" {
				t.Fatalf("%q: a transaction was begun: %q", sql, cn.Batches)
			}
		}
		if runs > 1 {
			t.Fatalf("%q ran: %q", sql, cn.Batches)
		}
	}
	refuse("SELECT 1 UPDATE dbo.invoices SET name = N'x'", mssqltest.Script{Plan: []string{"SELECT", "UPDATE"}}, false, "found 2")
	refuse("SELECT 1; SELECT 2", mssqltest.Script{Plan: []string{"SELECT", "SELECT"}}, true, "found 2")
	refuse("UPDATE dbo.invoices SET name = N'x'", mssqltest.Script{}, true, "read_only call runs a SELECT")
	refuse("SELECT * INTO dbo.copy FROM dbo.invoices", mssqltest.Script{Plan: []string{"SELECT INTO"}}, true, "read_only")
	refuse("EXEC dbo.purge", mssqltest.Script{}, false, "EXECUTE PROC")
	refuse("IF 1 = 1 UPDATE dbo.invoices SET name = N'x'", mssqltest.Script{Plan: []string{"StmtCond:UPDATE"}}, false, "StmtCond")
	refuse("DROP TABLE dbo.invoices", mssqltest.Script{}, false, "DROP")
	refuse("SELECT nope FROM dbo.missing", mssqltest.Script{PlanErr: &mssqltest.Error{Number: 208, Message: "Invalid object name 'dbo.missing'."}}, true, "Invalid object name")
	refuse("SELECT secret FROM dbo.vault", mssqltest.Script{PlanErr: &mssqltest.Error{Number: 262, Message: "SHOWPLAN permission denied in database 'billing'."}}, true, "GRANT SHOWPLAN")
	// SQL Server compiles a showplan only for what the user may run, so a
	// write in read_only is refused by the reader's own permissions at plan
	// time (seen live, 2026-11-18), before any transaction.
	refuse("DELETE FROM dbo.invoices", mssqltest.Script{PlanErr: &mssqltest.Error{Number: 229, Message: "The DELETE permission was denied on the object 'invoices', database 'billing', schema 'dbo'."}}, true, "db plan: mssql: The DELETE permission was denied")
	// 262 is any permission denied in the database; only SHOWPLAN gets the hint.
	srv.SetScript("CREATE TABLE dbo.copy (id int)", mssqltest.Script{PlanErr: &mssqltest.Error{Number: 262, Message: "CREATE TABLE permission denied in database 'billing'."}})
	if _, err := c.Query(ctx, leg(srv), "CREATE TABLE dbo.copy (id int)", false); err == nil || !strings.HasPrefix(err.Error(), "db plan: ") || strings.Contains(err.Error(), "GRANT SHOWPLAN") {
		t.Fatalf("CREATE TABLE denied: %v", err)
	}

	// A read-only user that cannot be impersonated stops the call at setup.
	other := leg(srv)
	other.ReadAs = "nobody"
	if _, err := c.Query(ctx, other, "SELECT id, name, amount, ref, blob FROM dbo.invoices", true); err == nil || !strings.Contains(err.Error(), "Cannot execute as") {
		t.Fatalf("unknown reader: %v", err)
	}
	other.ReadAs = ""
	n := len(srv.Conns())
	if _, err := c.Query(ctx, other, "SELECT id, name, amount, ref, blob FROM dbo.invoices", true); err == nil || !strings.Contains(err.Error(), "no read-only user") || len(srv.Conns()) != n {
		t.Fatalf("no reader: %v", err)
	}
	// ...but a read_write call does not need one.
	if _, err := c.Query(ctx, other, "UPDATE dbo.invoices SET name = N'x' WHERE id = 2", false); err != nil {
		t.Fatal(err)
	}
	// A run-time error is an error, after the plan admitted the statement.
	srv.SetScript("DELETE FROM dbo.invoices WHERE id = 1", mssqltest.Script{Err: &mssqltest.Error{Number: 547, Message: "The DELETE statement conflicted with the REFERENCE constraint."}})
	if _, err := c.Query(ctx, leg(srv), "DELETE FROM dbo.invoices WHERE id = 1", false); err == nil || !strings.Contains(err.Error(), "conflicted") {
		t.Fatalf("run error: %v", err)
	}
	if b := srv.Conns()[len(srv.Conns())-1].Batches; b[len(b)-1] == "COMMIT TRANSACTION" {
		t.Fatal("committed after an error")
	}
	// Escape hatches never reach the server.
	n = len(srv.Conns())
	if _, err := c.Query(ctx, leg(srv), "SELECT * FROM OPENROWSET(BULK 'C:\\x', SINGLE_CLOB) x", true); !errors.Is(err, mssqlexec.ErrEscapeHatch) || len(srv.Conns()) != n {
		t.Fatalf("escape hatch: %v", err)
	}
}

// TestQueryBounds: rows and bytes past the bounds are not kept; a read_only
// statement is cut, a read_write one read to its end before the commit.
func TestQueryBounds(t *testing.T) {
	srv := newServer(t)
	cols := []mssqltest.Column{{Name: "id", Type: "int"}, {Name: "note", Type: "nvarchar"}}
	var rows [][]any
	for i := 1; i <= 50; i++ {
		rows = append(rows, []any{i, strings.Repeat("n", 40)})
	}
	srv.SetScript("SELECT id, note FROM dbo.log", mssqltest.Script{Columns: cols, Rows: rows})
	ctx := context.Background()
	c := mssqlexec.Config{Timeout: 5 * time.Second, MaxRows: 5}
	for _, ro := range []bool{true, false} {
		res, err := c.Query(ctx, leg(srv), "SELECT id, note FROM dbo.log", ro)
		if err != nil || res.RowCount != 5 || !res.Truncated || res.Rows[4][0] != int64(5) {
			t.Fatalf("rows (read_only %v): %+v %v", ro, res, err)
		}
	}
	if b := srv.Conns()[1].Batches; b[len(b)-1] != "COMMIT TRANSACTION" {
		t.Fatalf("read_write after truncation: %q", b)
	}
	small := mssqlexec.Config{Timeout: 5 * time.Second, MaxBytes: 60}
	res, err := small.Query(ctx, leg(srv), "SELECT id, note FROM dbo.log", true)
	if err != nil || res.RowCount != 1 || !res.Truncated {
		t.Fatalf("bytes: %+v %v", res, err)
	}
}

// TestQueryTransport: the password travels only inside TLS to a server whose
// certificate chains to the target's CA; a server that offers no encryption or
// another certificate never sees a login; require trusts any certificate;
// strict is TDS 8.0; a wrong password and a hung statement are errors that
// name no password.
func TestQueryTransport(t *testing.T) {
	ctx := context.Background()
	c := mssqlexec.Config{Timeout: 5 * time.Second}
	const sql = "SELECT id FROM dbo.t"
	script := mssqltest.Script{Columns: []mssqltest.Column{{Name: "id", Type: "int"}}, Rows: [][]any{{7}}}

	// No encryption on offer: refused before the login.
	srv := newServer(t)
	srv.SetScript(sql, script)
	srv.RefuseEncryption(true)
	if _, err := c.Query(ctx, leg(srv), sql, true); err == nil || !strings.Contains(err.Error(), "encryption") {
		t.Fatalf("no encryption: %v", err)
	}
	for _, cn := range srv.Conns() {
		if cn.LoggedIn {
			t.Fatalf("a login reached a server without TLS: %+v", cn)
		}
	}
	srv.RefuseEncryption(false)

	// A certificate the target's CA did not sign: no login.
	stranger := newServer(t)
	l := leg(srv)
	l.CA = stranger.CA()
	if _, err := c.Query(ctx, l, sql, true); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("untrusted certificate: %v", err)
	}
	// No CA: the system roots, which did not sign it either.
	l.CA = nil
	if _, err := c.Query(ctx, l, sql, true); err == nil {
		t.Fatal("system roots trusted the test CA")
	}
	for _, cn := range srv.Conns() {
		if cn.LoggedIn {
			t.Fatalf("a login reached an unverified server: %+v", cn)
		}
	}
	// require: encrypted, unverified.
	l.CA = stranger.CA()
	if res, err := (mssqlexec.Config{Timeout: 5 * time.Second, TLS: mssqlexec.TLSRequire}).Query(ctx, l, sql, true); err != nil || res.RowCount != 1 {
		t.Fatalf("require: %+v %v", res, err)
	}

	// strict: TLS first, TDS 8.0, verified.
	srv.SetStrict(true)
	n := len(srv.Conns())
	if res, err := (mssqlexec.Config{Timeout: 5 * time.Second, TLS: mssqlexec.TLSStrict}).Query(ctx, leg(srv), sql, true); err != nil || res.RowCount != 1 {
		t.Fatalf("strict: %+v %v", res, err)
	}
	if cn := srv.Conns()[n]; !cn.Strict || !cn.Login.TDS80 || cn.TLS < 0x0303 {
		t.Fatalf("strict connection: %+v", cn)
	}
	l = leg(srv)
	l.CA = stranger.CA()
	if _, err := (mssqlexec.Config{Timeout: 5 * time.Second, TLS: mssqlexec.TLSStrict}).Query(ctx, l, sql, true); err == nil {
		t.Fatal("strict trusted another CA")
	}
	srv.SetStrict(false)

	// A wrong password: the server refuses, the error names neither.
	l = leg(srv)
	l.Secret = "Not-The-Vaulted-One"
	if _, err := c.Query(ctx, l, sql, true); err == nil || !strings.Contains(err.Error(), "db auth failed") || strings.Contains(err.Error(), l.Secret) || strings.Contains(err.Error(), password) {
		t.Fatalf("wrong password: %v", err)
	}
	// A Windows name would be NTLM: refused before any connection.
	l = leg(srv)
	l.User = "CORP\\svc"
	n = len(srv.Conns())
	if _, err := c.Query(ctx, l, sql, true); err == nil || len(srv.Conns()) != n {
		t.Fatalf("windows login: %v", err)
	}

	// A statement that never answers ends at the deadline with an attention.
	srv.SetScript("SELECT id FROM dbo.slow", mssqltest.Script{Hang: true, Columns: script.Columns})
	quick := mssqlexec.Config{Timeout: time.Second}
	start := time.Now()
	n = len(srv.Conns())
	if _, err := quick.Query(ctx, leg(srv), "SELECT id FROM dbo.slow", true); err == nil {
		t.Fatal("a hung statement returned")
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("took %v", d)
	}
	if cn := srv.Conns()[n]; cn.Attentions == 0 {
		t.Fatalf("no attention sent: %+v", cn)
	}
	if _, err := (mssqlexec.Config{TLS: "disable"}).Query(ctx, leg(srv), sql, true); err == nil {
		t.Fatal("unknown TLS mode accepted")
	}
}
