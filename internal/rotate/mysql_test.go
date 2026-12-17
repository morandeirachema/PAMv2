package rotate

import (
	"context"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestMySQLRotation (PAMv2's Phase 29): the account changes its own password
// on a server that checks it by scramble; afterwards the new one signs in and
// the old one does not.
func TestMySQLRotation(t *testing.T) {
	srv := mysqltest.Start(t, "app", "Old-Pa55")
	tg := store.Target{Name: "my-01", Host: srv.Host, Port: srv.Port, Protocol: "mysql"}
	c := MySQLConnector{}
	ctx := context.Background()
	if err := c.Verify(ctx, tg, "app", "Old-Pa55"); err != nil {
		t.Fatal(err)
	}
	if err := c.Rotate(ctx, tg, "app", "Old-Pa55", "New-Pa55-x"); err != nil {
		t.Fatal(err)
	}
	if srv.Password() != "New-Pa55-x" {
		t.Fatalf("the server holds %q", srv.Password())
	}
	if err := c.Verify(ctx, tg, "app", "Old-Pa55"); err == nil {
		t.Fatal("the old password still signs in")
	}
	if err := c.Rotate(ctx, tg, "app", "wrong", "x"); err == nil {
		t.Fatal("a rotation signed in with the wrong password")
	}
	if got := mysqlQuote(`a'b\c`, false); got != `'a''b\\c'` {
		t.Fatalf("quoting: %s", got)
	}
	if got := mysqlQuote(`a'b\c`, true); got != `'a''b\c'` {
		t.Fatalf("quoting under NO_BACKSLASH_ESCAPES: %s", got)
	}
}

// TestAMySQLRotationSaysNoPassword (the review of 2026-12-16): a server
// without REPLACE (MariaDB, MySQL before 8.0.13) is asked again without it
// and the rotation holds; a refusal is reported without the server's echo of
// the statement, which holds both passwords; a password with a quote rotates.
func TestAMySQLRotationSaysNoPassword(t *testing.T) {
	srv := mysqltest.Start(t, "app", "Old-Pa55")
	tg := store.Target{Name: "my-01", Host: srv.Host, Port: srv.Port, Protocol: "mysql"}
	c := MySQLConnector{}
	ctx := context.Background()
	srv.SetRefuseAlter("replace")
	if err := c.Rotate(ctx, tg, "app", "Old-Pa55", "New'Pa55"); err != nil || srv.Password() != "New'Pa55" {
		t.Fatalf("without REPLACE: %v, the server holds %q", err, srv.Password())
	}
	srv.SetRefuseAlter("all")
	err := c.Rotate(ctx, tg, "app", "New'Pa55", "Third-Pa55")
	if err == nil || strings.Contains(err.Error(), "Pa55") || !strings.Contains(err.Error(), "1064") {
		t.Fatalf("a refusal must say its code and no password: %v", err)
	}
}

// TestMariaDBRotation (PAMv2's Phase 34): on MariaDB, whose ALTER USER needs
// CREATE USER even of oneself, the account sets its own password with SET
// PASSWORD = PASSWORD(…), which any account may; no ALTER USER is sent, the
// new password signs in and the old one does not.
func TestMariaDBRotation(t *testing.T) {
	srv := mysqltest.Start(t, "app", "Old-Pa55")
	srv.SetVersion("11.4.4-MariaDB-pamv2-test")
	tg := store.Target{Name: "maria-01", Host: srv.Host, Port: srv.Port, Protocol: "mysql"}
	c := MySQLConnector{}
	ctx := context.Background()
	if err := c.Rotate(ctx, tg, "app", "Old-Pa55", "New'Pa55-m"); err != nil {
		t.Fatal(err)
	}
	if srv.Password() != "New'Pa55-m" {
		t.Fatalf("the server holds %q", srv.Password())
	}
	for _, q := range srv.Queries() {
		if strings.HasPrefix(q, "ALTER USER") {
			t.Fatalf("an ALTER USER reached MariaDB: %q", q)
		}
	}
	if err := c.Verify(ctx, tg, "app", "Old-Pa55"); err == nil {
		t.Fatal("the old password still signs in")
	}
	if err := c.Verify(ctx, tg, "app", "New'Pa55-m"); err != nil {
		t.Fatal(err)
	}
}
