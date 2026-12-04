package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testCallResults covers the Phase 32 retention table: insert-once (a second
// row for a call is ErrConflict and leaves the first intact), every field read
// back as written with CreatedAt assigned, Live as the expiry rule, and a
// sweep that removes exactly the rows at or past their expiry.
func testCallResults(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC()
	_, err := st.GetCallResult(ctx, "c1")
	wantErr(t, err, store.ErrNotFound)

	r := &store.CallResult{CallID: "c1", SessionID: "s1", Agent: "bot", Tool: "ssh_exec", SHA256: "ab12", Bytes: 42, Sealed: "v1:sealed", ExpiresAt: now.Add(time.Hour)}
	must(t, st.PutCallResult(ctx, r))
	if r.CreatedAt.IsZero() {
		t.Fatal("created_at not assigned")
	}
	wantErr(t, st.PutCallResult(ctx, &store.CallResult{CallID: "c1", SessionID: "s2", Agent: "x", Tool: "y", SHA256: "cd", Bytes: 1, Sealed: "v1:other", ExpiresAt: now.Add(time.Hour)}), store.ErrConflict)
	got, err := st.GetCallResult(ctx, "c1")
	must(t, err)
	if got.SessionID != "s1" || got.Agent != "bot" || got.Tool != "ssh_exec" || got.SHA256 != "ab12" || got.Bytes != 42 || got.Sealed != "v1:sealed" {
		t.Fatalf("read back: %+v", got)
	}
	// PostgreSQL keeps microseconds; the round trip may drop the nanoseconds.
	if got.CreatedAt.IsZero() || got.ExpiresAt.Sub(r.ExpiresAt).Abs() > time.Microsecond {
		t.Fatalf("times: %+v want expires %v", got, r.ExpiresAt)
	}
	if !got.Live(now) || got.Live(now.Add(2*time.Hour)) {
		t.Fatal("Live is not the expiry rule")
	}

	must(t, st.PutCallResult(ctx, &store.CallResult{CallID: "c2", SessionID: "s1", Agent: "bot", Tool: "db_query", SHA256: "ef", Bytes: 2, Sealed: "v1:old", ExpiresAt: now.Add(-time.Minute)}))
	must(t, st.PutCallResult(ctx, &store.CallResult{CallID: "c3", SessionID: "s1", Agent: "bot", Tool: "db_query", SHA256: "ef", Bytes: 2, Sealed: "v1:edge", ExpiresAt: now}))
	// An expired row not yet swept is still returned: the reader applies Live.
	if old, err := st.GetCallResult(ctx, "c2"); err != nil || old.Live(now) {
		t.Fatalf("unswept expired row: %+v %v", old, err)
	}
	n, err := st.SweepCallResults(ctx, now)
	must(t, err)
	if n != 2 {
		t.Fatalf("swept %d, want 2 (the past one and the one expiring now)", n)
	}
	for _, id := range []string{"c2", "c3"} {
		_, err = st.GetCallResult(ctx, id)
		wantErr(t, err, store.ErrNotFound)
	}
	if _, err := st.GetCallResult(ctx, "c1"); err != nil {
		t.Fatalf("a live row was swept: %v", err)
	}
	if n, _ := st.SweepCallResults(ctx, now); n != 0 {
		t.Fatalf("second sweep removed %d", n)
	}
}
