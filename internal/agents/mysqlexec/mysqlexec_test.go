package mysqlexec

import (
	"context"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
)

// TestOneStatementReadOnly (PAMv2's Phase 29): a read_only statement runs in a
// read-only transaction the server holds and is rolled back; a write there is
// the server's refusal; read_write writes; a second statement and the
// server's files are refused before a connection is made.
func TestOneStatementReadOnly(t *testing.T) {
	srv := mysqltest.Start(t, "agent_ro", "Vaulted-Pa55")
	leg := Leg{Host: srv.Host, Port: srv.Port, User: "agent_ro", Secret: "Vaulted-Pa55"}
	c := Config{}
	ctx := context.Background()
	res, err := c.Query(ctx, leg, "SELECT id FROM orders", true)
	if err != nil || res.RowCount != 2 || res.Columns[0] != "v" || res.Rows[0][0] != "SELECT id FROM orders" || res.Rows[1][0] != nil {
		t.Fatalf("a read: %+v %v", res, err)
	}
	q := srv.Queries()
	if len(q) != 4 || q[0] != "SET SESSION TRANSACTION READ ONLY" || q[1] != "START TRANSACTION READ ONLY" || q[3] != "ROLLBACK" {
		t.Fatalf("the server saw %q", q)
	}
	// read_only runs what reads, and nothing else reaches the server: DDL
	// would commit the read-only transaction and run (the review of
	// 2026-12-16), and the server's own administration is no read.
	before0 := len(srv.Queries())
	for _, sql := range []string{"DELETE FROM orders", "DROP TABLE orders", "  /* x */ TRUNCATE orders", "GRANT ALL ON *.* TO x", "SHUTDOWN", "KILL 7", "SET GLOBAL read_only = 0", "CALL p()"} {
		if _, err := c.Query(ctx, leg, sql, true); err == nil || !strings.Contains(err.Error(), "ask for read_write") {
			t.Fatalf("%q in read_only: %v", sql, err)
		}
	}
	if len(srv.Queries()) != before0 {
		t.Fatal("a statement read_only refuses reached the server")
	}
	for _, sql := range []string{"SHOW TABLES", "  (SELECT 1)", "/* why */ select 1", "WITH x AS (SELECT 1) SELECT * FROM x", "EXPLAIN SELECT 1"} {
		if !ReadsOnly(sql) {
			t.Fatalf("%q reads", sql)
		}
	}
	if res, err := c.Query(ctx, leg, "DELETE FROM orders WHERE id = 1", false); err != nil || res.Command != "OK 1" {
		t.Fatalf("read_write: %+v %v", res, err)
	}
	before := len(srv.Queries())
	for _, sql := range []string{"SELECT 1; DROP TABLE orders", "SELECT * FROM t INTO OUTFILE '/tmp/x'", "LOAD DATA INFILE '/etc/passwd' INTO TABLE t", "SELECT LOAD_FILE('/etc/shadow')",
		"SELECT LOAD_FILE/**/('/etc/passwd')", "SELECT * FROM t INTO/**/OUTFILE '/tmp/y'", "SELECT 1 /*! , LOAD_FILE('/etc/passwd') */", "SELECT 1 -- x\n INTO OUTFILE '/tmp/z'"} {
		if _, err := c.Query(ctx, leg, sql, true); err == nil {
			t.Fatalf("%q ran", sql)
		}
	}
	if len(srv.Queries()) != before {
		t.Fatal("a refused statement reached the server")
	}
	if _, err := c.Query(ctx, Leg{Host: srv.Host, Port: srv.Port, User: "agent_ro", Secret: "wrong"}, "SELECT 1", true); err == nil || !strings.Contains(err.Error(), "1045") {
		t.Fatalf("a wrong password: %v", err)
	}
}
