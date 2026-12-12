package pgstore_test

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// scratchDB creates a database of its own for one test and returns its URL;
// skipped without PAM_TEST_DATABASE_URL.
func scratchDB(t *testing.T) string {
	t.Helper()
	base := os.Getenv("PAM_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set; skipping live Postgres test")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("pamv2_onename_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
		_ = admin.Close(context.Background())
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

// TestOneNamePerPersonFromBefore is PAMv2's Phase 9 on a database written
// before it (migrations up to 0081): its people, their sessions, second
// factors, grants and safe memberships in the capitals single sign-on kept
// become the one spelling, and the server reads them; two rows that would
// become one refuse the start, -one-name lists them, and the operator's
// choice lets it through.
func TestOneNamePerPersonFromBefore(t *testing.T) {
	dsn := scratchDB(t)
	ctx := context.Background()
	before := pgstore.ServerTrack()
	before.Last = "0081"
	if err := pgstore.MigrateTracks(ctx, dsn, before); err != nil {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// Written before: one person in capitals, a clash between two others.
	exec(`INSERT INTO users (username, role, token_hash, active) VALUES ('Alice.Smith@Corp.example', 'user', 'h1', true), ('Bob', 'user', 'h2', true), ('bob', 'user', 'h3', true)`)
	exec(`INSERT INTO targets (name, host, port, os_type, protocol) VALUES ('web-01', '10.0.0.1', 22, 'linux', 'ssh')`)
	exec(`INSERT INTO target_grants (target_id, subject_type, subject) SELECT id, 'user', 'Alice.Smith@Corp.example' FROM targets WHERE name = 'web-01'`)
	exec(`INSERT INTO target_grants (target_id, subject_type, subject) SELECT id, 'role', 'Auditor-Team' FROM targets WHERE name = 'web-01'`)
	exec(`INSERT INTO mfa_enrollments (username, secret_enc, confirmed) VALUES ('Alice.Smith@Corp.example', 'v2:x', true)`)
	// The account that will be dropped holds a live sign-in, a factor and a
	// grant of its own; none of them is the kept Bob's.
	exec(`INSERT INTO sessions (username, role, token_hash, expires_at) VALUES ('bob', 'user', 'sess-of-the-dropped', now() + interval '1 hour')`)
	exec(`INSERT INTO mfa_enrollments (username, secret_enc, confirmed) VALUES ('bob', 'v2:y', true)`)
	exec(`INSERT INTO target_grants (target_id, subject_type, subject) SELECT id, 'user', 'bob' FROM targets WHERE name = 'web-01'`)

	// As where pam-server has run the agent broker: its migration 0055 moved
	// the server's agent keys away and dropped the table. 0083 must not need it.
	exec(`DROP TABLE agent_keys CASCADE`)

	err = pgstore.Migrate(ctx, dsn)
	if err == nil || !strings.Contains(err.Error(), "one name per person") || !strings.Contains(err.Error(), "users: Bob, bob") {
		t.Fatalf("a clash did not refuse the migration: %v", err)
	}
	clashes, err := pgstore.NameClashes(ctx, dsn)
	if err != nil || len(clashes) != 1 || clashes[0].Table != "users" || clashes[0].Canon != "bob" {
		t.Fatalf("the clashes listed: %+v %v", clashes, err)
	}
	deleted, left, err := pgstore.KeepNames(ctx, dsn, []string{"Bob"})
	if err != nil || deleted["users"] != 1 || len(left) != 0 {
		t.Fatalf("keeping Bob: deleted %v, left %+v, %v", deleted, left, err)
	}
	// What the dropped account held went with it (audit of 2026-12-10: its
	// sign-in, factor and grant became the kept person's on the rename).
	if deleted["sessions"] != 1 || deleted["mfa_enrollments"] != 1 || deleted["target_grants"] != 1 {
		t.Fatalf("the dropped account's own rows: %v", deleted)
	}

	st, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the server does not start once the operator chose: %v", err)
	}
	defer st.Close()
	if u, err := st.GetUserByUsername(ctx, "alice.smith@corp.example"); err != nil || u.TokenHash != "h1" {
		t.Fatalf("Alice under her one name: %+v %v", u, err)
	}
	if u, err := st.GetUserByUsername(ctx, "bob"); err != nil || u.TokenHash != "h2" {
		t.Fatalf("the kept Bob, renamed: %+v %v", u, err)
	}
	var subjects []string
	rows, _ := db.Query(ctx, `SELECT subject FROM target_grants ORDER BY subject`)
	subjects, err = pgx.CollectRows(rows, pgx.RowTo[string])
	slices.Sort(subjects) // byte order, whatever the database's collation
	if err != nil || len(subjects) != 2 || subjects[0] != "Auditor-Team" || subjects[1] != "alice.smith@corp.example" {
		t.Fatalf("grants after: %v %v (a role's name is not a person's and keeps its own)", subjects, err)
	}
	var factor string
	var inherited int
	if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM sessions WHERE username = 'bob') + (SELECT count(*) FROM mfa_enrollments WHERE username = 'bob') + (SELECT count(*) FROM target_grants WHERE subject = 'bob')`).Scan(&inherited); err != nil || inherited != 0 {
		t.Fatalf("the kept Bob inherited %d row(s) of the dropped account: %v", inherited, err)
	}
	if err := db.QueryRow(ctx, `SELECT username FROM mfa_enrollments`).Scan(&factor); err != nil || factor != "alice.smith@corp.example" {
		t.Fatalf("the second factor: %q %v", factor, err)
	}
	// Its secret is still sealed under the spelling it was enrolled with, and
	// the row says which (PAMv2's Phase 15: without it, every factor enrolled
	// under capitals stopped opening after a real upgrade from v0.1.1).
	if e, err := st.GetMFAEnrollment(ctx, "alice.smith@corp.example"); err != nil || e.SealedAs != "Alice.Smith@Corp.example" || e.SecretEnc != "v2:x" {
		t.Fatalf("the factor's sealing spelling: %+v %v", e, err)
	}
}

// TestSealedAsAfterAnEarlier0083 is a database that applied migration 0083
// before it kept the sealing spelling (a deployment that ran main between the
// audit of 2026-12-10 and PAMv2's Phase 15): 0090 gives it the column, empty,
// and the server reads and writes second factors on it.
func TestSealedAsAfterAnEarlier0083(t *testing.T) {
	dsn := scratchDB(t)
	ctx := context.Background()
	before := pgstore.ServerTrack()
	before.Last = "0089"
	if err := pgstore.MigrateTracks(ctx, dsn, before); err != nil {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	for _, q := range []string{
		`ALTER TABLE mfa_enrollments DROP COLUMN sealed_as`, // 0083 as it was
		`INSERT INTO mfa_enrollments (username, secret_enc, confirmed) VALUES ('carol', 'v2:z', true)`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	st, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the server does not start: %v", err)
	}
	defer st.Close()
	if e, err := st.GetMFAEnrollment(ctx, "carol"); err != nil || e.SealedAs != "" || e.SecretEnc != "v2:z" {
		t.Fatalf("a factor written before: %+v %v", e, err)
	}
}
