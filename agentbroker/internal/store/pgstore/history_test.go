package pgstore_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestOneMigrationHistory is PAMv2's Phase 3, last step: one database has one
// migration history. A database shared with the server as Phase 3's first step
// left it, the agent broker's own history in its schema, has that history
// adopted into the one schema_migrations under "broker/", its versions and
// when each was applied kept, and its own table dropped; the migrations it had
// not applied run after it. A second start of either program adds nothing,
// and the server's start leaves the agent broker's rows alone.
func TestOneMigrationHistory(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)
	server, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	server.Close()
	old, err := pgstore.OpenLegacyIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatal(err)
	}
	old.Close()

	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	count := func(q string, args ...any) int {
		var n int
		if err := conn.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const brokerQ = `SELECT count(*) FROM public.schema_migrations WHERE version LIKE 'broker/%'`
	const serverQ = `SELECT count(*) FROM public.schema_migrations WHERE version NOT LIKE 'broker/%'`
	own := count(`SELECT count(*) FROM broker.schema_migrations`)
	firstApplied := count(`SELECT count(*) FROM broker.schema_migrations WHERE version = '0001_init'`)
	serverBefore := count(serverQ)
	if own == 0 || firstApplied != 1 || count(brokerQ) != 0 {
		t.Fatalf("the database as step 1 left it: %d rows of its own, %d broker/ rows", own, count(brokerQ))
	}
	var firstAt string
	if err := conn.QueryRow(ctx, `SELECT applied_at::text FROM broker.schema_migrations WHERE version = '0001_init'`).Scan(&firstAt); err != nil {
		t.Fatal(err)
	}

	broker, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the agent broker's start: %v", err)
	}
	broker.Close()
	var ownLeft bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('broker.schema_migrations') IS NOT NULL`).Scan(&ownLeft); err != nil || ownLeft {
		t.Fatalf("the agent broker's own history table is left: %v %v", ownLeft, err)
	}
	adopted := count(brokerQ)
	if adopted < own || count(`SELECT count(*) FROM public.schema_migrations WHERE version = 'broker/0001_init'`) != 1 {
		t.Fatalf("adopted %d of its %d rows, plus what it had not applied", adopted, own)
	}
	var firstAtNow string
	if err := conn.QueryRow(ctx, `SELECT applied_at::text FROM public.schema_migrations WHERE version = 'broker/0001_init'`).Scan(&firstAtNow); err != nil || firstAtNow != firstAt {
		t.Fatalf("when it was applied was not kept: %q, was %q (%v)", firstAtNow, firstAt, err)
	}
	if count(serverQ) != serverBefore {
		t.Fatal("the agent broker's start changed the server's history")
	}

	// A second start of either program adds nothing.
	again, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
	server2, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	server2.Close()
	if count(brokerQ) != adopted || count(serverQ) != serverBefore {
		t.Fatalf("a second start changed the history: broker/ %d→%d, server %d→%d", adopted, count(brokerQ), serverBefore, count(serverQ))
	}
}

// TestOneMigrationHistoryFromScratch: an empty database the agent broker
// starts on records every one of its migrations under "broker/" beside the
// server's, and keeps no history table of its own.
func TestOneMigrationHistoryFromScratch(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)
	st, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var broker, server int
	var ownLeft bool
	if err := conn.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM public.schema_migrations WHERE version LIKE 'broker/%'),
		(SELECT count(*) FROM public.schema_migrations WHERE version NOT LIKE 'broker/%'),
		to_regclass('broker.schema_migrations') IS NOT NULL`).Scan(&broker, &server, &ownLeft); err != nil {
		t.Fatal(err)
	}
	if broker == 0 || server == 0 || ownLeft {
		t.Fatalf("one history from scratch: %d broker/ rows, %d server rows, own table left %v", broker, server, ownLeft)
	}
}
