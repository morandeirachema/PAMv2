package pgstore_test

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestBothProgramsInOneDatabase is PAMv2's Phase 3, step 1: the server in the
// database's default schema and the agent broker in a schema of its own run
// against one database. Each migrates, keeps its own history and reads only
// its own rows, although both define a table named targets; a second start of
// each applies nothing. It uses a scratch database: the shared test database
// belongs to the other tests.
func TestBothProgramsInOneDatabase(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)

	server, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the server in the shared database: %v", err)
	}
	defer server.Close()
	broker, err := pgstore.OpenIn(ctx, dsn, "broker")
	if err != nil {
		t.Fatalf("the agent broker in its schema of the shared database: %v", err)
	}
	defer broker.Close()

	// Both define targets; each sees only its own.
	if err := server.CreateTarget(ctx, &serverstore.Target{Name: "srv-01", Host: "10.0.0.1", Port: 22, Protocol: "ssh", OSType: "linux"}); err != nil {
		t.Fatal(err)
	}
	if err := broker.CreateTarget(ctx, &store.Target{Name: "brk-01", Kind: "ssh", Host: "10.0.0.2", Port: 22}); err != nil {
		t.Fatal(err)
	}
	st, err := server.ListTargets(ctx, 100, 0)
	if err != nil || len(st) != 1 || st[0].Name != "srv-01" {
		t.Fatalf("the server's targets: %+v %v", st, err)
	}
	bt, err := broker.ListTargets(ctx)
	if err != nil || len(bt) != 1 || bt[0].Name != "brk-01" {
		t.Fatalf("the agent broker's targets: %+v %v", bt, err)
	}

	// Every table is where its program put it: chain_events only in the
	// agent broker's schema, the server's sessions table only in the default.
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	schemasOf := func(table string) []string {
		rows, err := conn.Query(ctx, `SELECT table_schema FROM information_schema.tables WHERE table_name = $1 ORDER BY 1`, table)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := schemasOf("targets"); !slices.Equal(got, []string{"broker", "public"}) {
		t.Fatalf("targets lives in %v, want broker and public", got)
	}
	if got := schemasOf("chain_events"); !slices.Equal(got, []string{"broker"}) {
		t.Fatalf("the agent broker's chain_events lives in %v", got)
	}
	// One migration history (Phase 3): both programs' migrations in one table,
	// the agent broker's under "broker/".
	if got := schemasOf("schema_migrations"); !slices.Equal(got, []string{"public"}) {
		t.Fatalf("one migration history, in the default schema: %v", got)
	}
	count := func(q string) int {
		var n int
		if err := conn.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const serverQ = `SELECT count(*) FROM public.schema_migrations WHERE version NOT LIKE 'broker/%'`
	const brokerQ = `SELECT count(*) FROM public.schema_migrations WHERE version LIKE 'broker/%'`
	serverApplied, brokerApplied := count(serverQ), count(brokerQ)
	if serverApplied == 0 || brokerApplied == 0 {
		t.Fatalf("migrations recorded: server %d, agent broker %d", serverApplied, brokerApplied)
	}

	// A second start of each applies nothing and finds its rows.
	server2, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	server2.Close()
	broker2, err := pgstore.OpenIn(ctx, dsn, "broker")
	if err != nil {
		t.Fatal(err)
	}
	defer broker2.Close()
	if bt, err := broker2.ListTargets(ctx); err != nil || len(bt) != 1 {
		t.Fatalf("the agent broker's targets after a restart: %+v %v", bt, err)
	}
	if n, m := count(serverQ), count(brokerQ); n != serverApplied || m != brokerApplied {
		t.Fatalf("a second start applied migrations again: %d→%d, %d→%d", serverApplied, n, brokerApplied, m)
	}
}

// scratchDatabase creates a database of its own for one test, dropped when it
// ends, and returns its URL; the test is skipped without PAM_TEST_DATABASE_URL.
// The other tests keep the agent broker's tables in the shared test database.
func scratchDatabase(t *testing.T) string {
	t.Helper()
	base := os.Getenv("PAM_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("pamv2_scratch_%d", time.Now().UnixNano())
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

// TestOpenInRefusesASchemaItWouldNotCreate: the name goes into CREATE SCHEMA,
// so OpenIn takes only a plain lower-case name, and never one of PostgreSQL's
// own, before it connects anywhere.
func TestOpenInRefusesASchemaItWouldNotCreate(t *testing.T) {
	for _, bad := range []string{"Broker", "pg_toast", "information_schema", "public", "a-b", `x"; DROP TABLE targets; --`, "1st"} {
		if pgstore.ValidSchema(bad) {
			t.Fatalf("ValidSchema(%q) accepted it", bad)
		}
		if _, err := pgstore.OpenIn(context.Background(), "postgres://nobody@127.0.0.1:1/none", bad); err == nil {
			t.Fatalf("OpenIn accepted the schema %q", bad)
		}
	}
	for _, ok := range []string{"broker", "pam_broker", "_b2"} {
		if !pgstore.ValidSchema(ok) {
			t.Fatalf("ValidSchema(%q) refused it", ok)
		}
	}
}
