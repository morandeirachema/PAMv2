package dbexec

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestQueryJIT runs against a live PostgreSQL named by PAM_TEST_DATABASE_URL.
// It creates a role whose password is the "vaulted" secret and proves: the
// right password runs statements; the wrong one is refused by the server;
// read-only mode refuses writes at the server; one statement per call; rows cap.
func TestQueryJIT(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	// Registered first so it runs last: t.Cleanup is LIFO, and the drops below
	// need the connection still open (a defer would close it before them).
	t.Cleanup(func() { admin.Close(ctx) })
	// A crashed earlier run leaves the table and its grant behind, and the
	// grant blocks DROP ROLE; clear both so the test heals itself.
	_, _ = admin.Exec(ctx, `DROP TABLE IF EXISTS pam_jit_t`)
	_, _ = admin.Exec(ctx, `DROP ROLE IF EXISTS pam_jit_test`)
	if _, err := admin.Exec(ctx, `CREATE ROLE pam_jit_test LOGIN PASSWORD 'vaulted-db-pw'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, `DROP TABLE IF EXISTS pam_jit_t`)
		_, _ = admin.Exec(ctx, `DROP ROLE IF EXISTS pam_jit_test`)
	})
	if _, err := admin.Exec(ctx, `CREATE TABLE IF NOT EXISTS pam_jit_t (id int, name text); INSERT INTO pam_jit_t SELECT g, 'n'||g FROM generate_series(1,20) g; GRANT ALL ON pam_jit_t TO pam_jit_test`); err != nil {
		t.Fatal(err)
	}
	cc := admin.Config()
	c := Config{Timeout: 5 * time.Second, MaxRows: 5, SSLMode: "disable"}
	host, port, db := cc.Host, int(cc.Port), cc.Database

	res, err := c.Query(ctx, host, port, db, "pam_jit_test", "vaulted-db-pw", "SELECT id, name FROM pam_jit_t ORDER BY id", true)
	if err != nil || res.RowCount != 5 || !res.Truncated || res.Columns[1] != "name" || res.Rows[0][1] != "n1" {
		t.Fatalf("%+v %v", res, err)
	}
	// Byte bound: a wide result stops early and says so.
	small := c
	small.MaxBytes = 64
	res, err = small.Query(ctx, host, port, db, "pam_jit_test", "vaulted-db-pw", "SELECT repeat('x', 40) FROM generate_series(1,10)", true)
	if err != nil || !res.Truncated || res.RowCount != 1 {
		t.Fatalf("byte bound: %+v %v", res, err)
	}
	if _, err := c.Query(ctx, host, port, db, "pam_jit_test", "wrong", "SELECT 1", true); err == nil || !strings.Contains(err.Error(), "auth failed") || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := c.Query(ctx, host, port, db, "pam_jit_test", "vaulted-db-pw", "UPDATE pam_jit_t SET name='x' WHERE id=1", true); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("read-only not enforced by the server: %v", err)
	}
	res, err = c.Query(ctx, host, port, db, "pam_jit_test", "vaulted-db-pw", "UPDATE pam_jit_t SET name='x' WHERE id=1", false)
	if err != nil || res.Command != "UPDATE 1" || res.RowCount != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := c.Query(ctx, host, port, db, "pam_jit_test", "vaulted-db-pw", "SELECT 1; DROP TABLE pam_jit_t", false); err == nil || !strings.Contains(err.Error(), "one statement") {
		t.Fatalf("multi-statement: %v", err)
	}
	if _, err := c.Query(ctx, host, port, db, "pam_jit_test", "vaulted-db-pw", "SELECT * FROM nope", true); err == nil {
		t.Fatal("sql error must be an error")
	}
	// Escape hatches are refused before any connection, whatever the role could do.
	for _, sql := range []string{"COPY (SELECT 1) TO PROGRAM 'id'", "select pg_read_file('/etc/passwd')", "SELECT dblink_exec('x','y')", "select pg_terminate_backend(1)", "SET ROLE postgres", "ALTER SYSTEM SET x = 1", "create extension dblink"} {
		if _, err := c.Query(ctx, host, port, db, "pam_jit_test", "WRONG-PASSWORD-NEVER-USED", sql, true); !errors.Is(err, ErrEscapeHatch) {
			t.Fatalf("%q: %v", sql, err)
		}
	}
	// The server-side statement timeout is set: a long sleep is cut by the server.
	quick := c
	quick.Timeout = time.Second
	if _, err := quick.Query(ctx, host, port, db, "pam_jit_test", "vaulted-db-pw", "SELECT pg_sleep(5)", true); err == nil || !strings.Contains(strings.ToLower(err.Error()), "timeout") && !strings.Contains(err.Error(), "canceling") {
		t.Fatalf("timeout not enforced: %v", err)
	}
	weird := Config{SSLMode: "weird"}
	if _, err := weird.Query(ctx, host, port, db, "u", "p", "SELECT 1", true); err == nil {
		t.Fatal("bad sslmode accepted")
	}
}
