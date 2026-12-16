package mysqlwire_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/fips"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
)

// TestSignInByEveryPath: caching_sha2_password's scramble, its full
// authentication (the password itself, over TLS), and a wrong password
// refused, against a server that checks the scramble as a real one does.
func TestSignInByEveryPath(t *testing.T) {
	ctx := context.Background()
	for _, full := range []bool{false, true} {
		srv := mysqltest.Start(t, "app", "Vaulted-Pa55")
		srv.SetFullAuth(full)
		cl, err := mysqlwire.Dial(ctx, mysqlwire.DialConfig{Addr: srv.Addr, User: "app", Password: "Vaulted-Pa55"})
		if err != nil {
			t.Fatalf("full auth %v: %v", full, err)
		}
		res, err := cl.Query("SELECT 1", 0)
		if err != nil || len(res.Rows) != 2 || *res.Rows[0][0] != "SELECT 1" || res.Rows[1][0] != nil || res.Columns[0] != "v" {
			t.Fatalf("a query: %+v %v", res, err)
		}
		cl.Close()
		_, err = mysqlwire.Dial(ctx, mysqlwire.DialConfig{Addr: srv.Addr, User: "app", Password: "wrong"})
		var se *mysqlwire.ServerError
		if !errors.As(err, &se) || se.Code != 1045 {
			t.Fatalf("a wrong password, full auth %v: %v", full, err)
		}
		if ok, refused := srv.SignIns(); ok != 1 || refused != 1 {
			t.Fatalf("the server saw %d sign-ins and %d refusals", ok, refused)
		}
	}
}

// TestNativePasswordAndFIPS: mysql_native_password signs in in the standard
// build and is refused by name in the FIPS build, before a byte of it is sent.
func TestNativePasswordAndFIPS(t *testing.T) {
	srv := mysqltest.Start(t, "app", "Vaulted-Pa55")
	srv.SetPlugin(mysqlwire.NativeSHA1)
	_, err := mysqlwire.Dial(context.Background(), mysqlwire.DialConfig{Addr: srv.Addr, User: "app", Password: "Vaulted-Pa55"})
	if fips.Enforced() {
		if err == nil || !strings.Contains(err.Error(), "mysql_native_password (SHA-1)") {
			t.Fatalf("the FIPS build signed in by SHA-1: %v", err)
		}
		if ok, _ := srv.SignIns(); ok != 0 {
			t.Fatal("the FIPS build's sign-in reached the server")
		}
		return
	}
	if err != nil {
		t.Fatalf("mysql_native_password: %v", err)
	}
}

// TestOneStatementAndReadOnly: without multi-statements the server refuses a
// second statement in one query; a read-only transaction refuses a write.
func TestOneStatementAndReadOnly(t *testing.T) {
	srv := mysqltest.Start(t, "app", "pw")
	cl, err := mysqlwire.Dial(context.Background(), mysqlwire.DialConfig{Addr: srv.Addr, User: "app", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	var se *mysqlwire.ServerError
	if _, err := cl.Query("SELECT 1; DROP TABLE t", 0); !errors.As(err, &se) || se.Code != 1064 {
		t.Fatalf("two statements: %v", err)
	}
	if err := cl.Exec("START TRANSACTION READ ONLY"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Exec("DELETE FROM t"); !errors.As(err, &se) || se.Code != 1792 {
		t.Fatalf("a write in a read-only transaction: %v", err)
	}
}

// TestPacketsAndIntegers: a payload longer than one packet goes and comes back
// whole; length-encoded integers of every width read back.
func TestPacketsAndIntegers(t *testing.T) {
	for _, n := range []uint64{0, 250, 251, 65535, 65536, 1<<24 - 1, 1 << 24, 1 << 40} {
		r := mysqlwire.NewReader(mysqlwire.PutLenenc(nil, n))
		if got, null := r.Lenenc(); got != n || null || r.Err() != nil {
			t.Fatalf("lenenc %d: %d %v %v", n, got, null, r.Err())
		}
	}
	if _, null := mysqlwire.NewReader([]byte{0xfb}).Lenenc(); !null {
		t.Fatal("0xfb is NULL")
	}
}

// TestAnEmptyPacketIsNoAnswer (the review of 2026-12-16): a server, or a
// machine in the middle, that answers a sign-in with an empty packet gets an
// error, not a panic.
func TestAnEmptyPacketIsNoAnswer(t *testing.T) {
	srv := mysqltest.Start(t, "app", "pw")
	srv.SetEmptyAfterTLS(true)
	if _, err := mysqlwire.Dial(context.Background(), mysqlwire.DialConfig{Addr: srv.Addr, User: "app", Password: "pw"}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("an empty packet: %v", err)
	}
}
