package pgstore_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestTablesLeaveTheDefaultSchema is PAMv2's Phase 3, step 2: a database the
// agent broker wrote before it, with its tables in the default schema, has them
// moved into the agent broker's own schema on the first start, rows and
// migration history with them; a second start moves nothing; and the default
// schema then holds the server's tables, which no longer collide with the
// agent broker's on targets and the other names both define.
func TestTablesLeaveTheDefaultSchema(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)

	old, err := pgstore.OpenLegacy(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.CreateTarget(ctx, &store.Target{Name: "old-01", Kind: "ssh", Host: "10.0.0.9", Port: 22}); err != nil {
		t.Fatal(err)
	}
	if err := old.PutKeyMaterial(ctx, "audit_hmac_key", "v2:sealed"); err != nil {
		t.Fatal(err)
	}
	old.Close()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	tablesIn := func(schema string) int {
		var n int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname = $1`, schema).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var history int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.schema_migrations`).Scan(&history); err != nil {
		t.Fatal(err)
	}
	before := tablesIn("public")
	if before < 34 || tablesIn(pgstore.DefaultSchema) != 0 {
		t.Fatalf("the database as it was: %d tables in public, %d in %s", before, tablesIn(pgstore.DefaultSchema), pgstore.DefaultSchema)
	}
	rows, err := conn.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname = 'public'`)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}

	// The first start moves everything, in one go; key_material then joins the
	// table the server keeps in public (step 3), so one fewer stays in broker.
	st, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the first start: %v", err)
	}
	defer st.Close()
	regclass := func(name string) bool {
		var ok bool
		if err := conn.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, name).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if regclass("public.chain_events") || !regclass("broker.chain_events") {
		t.Fatal("chain_events did not move into broker")
	}
	// Every table it had is now in broker, or is one the two programs share
	// since a later step and so lives in public, in the server's shape.
	for _, name := range legacy {
		if !regclass("broker."+name) && !regclass("public."+name) {
			t.Errorf("%s is in neither schema after the move", name)
		}
	}
	if ts, err := st.ListTargets(ctx); err != nil || len(ts) != 1 || ts[0].Name != "old-01" {
		t.Fatalf("the target written before: %+v %v", ts, err)
	}
	if v, err := st.GetKeyMaterial(ctx, "audit_hmac_key"); err != nil || v != "v2:sealed" {
		t.Fatalf("the key material written before: %q %v", v, err)
	}
	// Its migration history moved with them, and joined the one history in the
	// default schema under "broker/" (Phase 3's last step); its own table is gone.
	var moved int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.schema_migrations WHERE version LIKE 'broker/%' AND substr(version, 8) <= $1`, pgstore.LegacyLast).Scan(&moved); err != nil || moved != history {
		t.Fatalf("the migration history moved with them: %d of %d, %v", moved, history, err)
	}
	if regclass("broker.schema_migrations") {
		t.Fatal("the agent broker's own history table is still there after its adoption")
	}

	// A second start moves nothing and applies nothing.
	recorded := func() int {
		var n int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM public.schema_migrations`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	afterFirst := recorded()
	again, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
	if n := recorded(); n != afterFirst {
		t.Fatalf("a second start applied migrations: %d recorded, %d after the first", n, afterFirst)
	}

	// The server's own start finds its schema in place beside the agent broker's.
	server, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the server in the same database: %v", err)
	}
	server.Close()
}
