package mysqlexec

import (
	"context"
	"errors"
	"testing"

	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestMySQLLive is db_query and the rotation on a real MySQL (PAMv2's Phase
// 29, CI's mysql job): a read in the server's read-only transaction, a write
// there refused by the server itself (1792), a second statement refused by
// it, read_write writing; then the account's password rotated, after which
// the new one signs in and the old one does not.
func TestMySQLLive(t *testing.T) {
	live := mysqltest.RealServer(t)
	live.Admin(t, "CREATE DATABASE IF NOT EXISTS pamtest", "CREATE TABLE IF NOT EXISTS pamtest.notes (id INT PRIMARY KEY, body VARCHAR(40))",
		"REPLACE INTO pamtest.notes VALUES (1, 'kept')", "DELETE FROM pamtest.notes WHERE id <> 1") // a run before this one, on the same server, added a row
	live.Account(t, "pam_agent", "Agent-Pa55-1", "SELECT, INSERT, DELETE ON pamtest.*")
	c := Config{}
	ctx := context.Background()
	leg := Leg{Host: live.Host, Port: live.Port, Database: "pamtest", User: "pam_agent", Secret: "Agent-Pa55-1"}
	res, err := c.Query(ctx, leg, "SELECT body FROM notes WHERE id = 1", true)
	if err != nil || res.RowCount != 1 || res.Rows[0][0] != "kept" {
		t.Fatalf("a read: %+v %v", res, err)
	}
	var se *mysqlwire.ServerError
	for _, sql := range []string{"DELETE FROM notes", "DROP TABLE notes"} {
		if _, err := c.Query(ctx, leg, sql, true); err == nil {
			t.Fatalf("%q ran in read_only", sql)
		}
	}
	// The session's own access mode, under the transaction's: a read-only
	// session refuses a write itself (the review of 2026-12-16).
	cl0, err := mysqlwire.Dial(ctx, mysqlwire.DialConfig{Addr: live.Addr, User: "pam_agent", Password: "Agent-Pa55-1", Database: "pamtest"})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl0.Exec("SET SESSION TRANSACTION READ ONLY"); err != nil {
		t.Fatal(err)
	}
	if err := cl0.Exec("DELETE FROM notes"); !errors.As(err, &se) || se.Code != 1792 {
		t.Fatalf("a write in a read-only session: %v", err)
	}
	cl0.Close()
	if res, err := c.Query(ctx, leg, "SELECT COUNT(*) FROM notes", true); err != nil || res.Rows[0][0] != "1" {
		t.Fatalf("the table after the refusals: %+v %v", res, err)
	}
	cl, err := mysqlwire.Dial(ctx, mysqlwire.DialConfig{Addr: live.Addr, User: "pam_agent", Password: "Agent-Pa55-1", Database: "pamtest"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Query("SELECT 1; DELETE FROM notes", 0); !errors.As(err, &se) || se.Code != 1064 {
		t.Fatalf("two statements on the real server: %v", err)
	}
	cl.Close()
	if res, err := c.Query(ctx, leg, "INSERT INTO notes VALUES (2, 'added')", false); err != nil || res.Command != "OK 1" {
		t.Fatalf("read_write: %+v %v", res, err)
	}
	tg := store.Target{Name: "my-01", Host: live.Host, Port: live.Port, Protocol: "mysql"}
	rc := rotate.MySQLConnector{}
	if err := rc.Rotate(ctx, tg, "pam_agent", "Agent-Pa55-1", "Agent-Pa55-2"); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	if err := rc.Verify(ctx, tg, "pam_agent", "Agent-Pa55-1"); err == nil {
		t.Fatal("the old password still signs in")
	}
	if err := rc.Verify(ctx, tg, "pam_agent", "Agent-Pa55-2"); err != nil {
		t.Fatalf("the new password: %v", err)
	}
}
