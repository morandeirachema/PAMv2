package pgstore_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestTheIndexIsBuiltFromATrailWrittenBefore is migration 0093 (PAMv2's
// Phase 17) on a database written before it: the sessions and runs already
// in the trail are in the index at the first start, and a second start adds
// nothing twice.
func TestTheIndexIsBuiltFromATrailWrittenBefore(t *testing.T) {
	dsn := scratchDB(t)
	ctx := context.Background()
	before := pgstore.ServerTrack()
	before.Last = "0092"
	if err := pgstore.MigrateTracks(ctx, dsn, before); err != nil {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	for _, r := range [][4]string{
		{"bob", "session.start", "target:web-01 host:\"h\":22 cred_user:root mode:interactive session:s1", ""},
		{"bob", "session.record", "target:web-01 cred_user:root file:a.cast", ""},
		{"bob", "session.end", "target:web-01", ""},
		{"bot", "broker.tool_call.executed", "tool:\"ssh_exec\" call:c1 status:executed session:\"r1\"", "r1"},
	} {
		if _, err := db.Exec(ctx, `INSERT INTO audit_events (actor, action, detail, session_id) VALUES ($1, $2, $3, $4)`, r[0], r[1], r[2], r[3]); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		st, err := pgstore.Open(ctx, dsn)
		if err != nil {
			t.Fatalf("start %d: %v", i+1, err)
		}
		got, err := st.SearchSessions(ctx, store.SessionQuery{})
		st.Close()
		if err != nil || len(got) != 2 {
			t.Fatalf("start %d: %d records: %+v %v", i+1, len(got), got, err)
		}
		if got[1].Actor != "bob" || got[1].Outcome != store.OutcomeEnded || !got[1].Recorded || got[0].Kind != store.SessionKindAgent || got[0].Calls != 1 {
			t.Fatalf("start %d: %+v", i+1, got)
		}
	}
}
