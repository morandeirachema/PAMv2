package rotate

import (
	"context"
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
	if got := mysqlQuote(`a'b\c`); got != `'a\'b\\c'` {
		t.Fatalf("quoting: %s", got)
	}
}
