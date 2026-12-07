package pgstore_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
)

// TestAuditStreamInFlight: the forward reader the SIEM export walks never
// passes an id whose INSERT has drawn it but not yet committed (Phase 39). A
// row committed above it waits; once the lower one commits both are read in
// order. A gap left by a rolled-back insert is passed once the row above it is
// older than the settle window.
func TestAuditStreamInFlight(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	first := &store.AuditEvent{Actor: "admin", Action: "target.create", Detail: "first"}
	if err := st.AppendAudit(ctx, first); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, "SET search_path TO "+pgstore.DefaultSchema); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var inflight int64
	if err := tx.QueryRow(ctx, `INSERT INTO audit_events (actor, action, detail) VALUES ('system', 'in.flight', 'held') RETURNING id`).Scan(&inflight); err != nil {
		t.Fatal(err)
	}
	above := &store.AuditEvent{Actor: "admin", Action: "target.delete", Detail: "above"}
	if err := st.AppendAudit(ctx, above); err != nil {
		t.Fatal(err)
	}
	if !(first.ID < inflight && inflight < above.ID) {
		t.Fatalf("ids %d %d %d are not in draw order", first.ID, inflight, above.ID)
	}
	got, err := st.ListAuditAfter(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != first.ID {
		t.Fatalf("read past an uncommitted id: %+v", got)
	}
	if rows, head, _ := st.AuditBacklog(ctx, first.ID, 100); rows != 1 || head != above.ID {
		t.Fatalf("backlog while in flight: rows=%d head=%d", rows, head)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ = st.ListAuditAfter(ctx, first.ID, 100)
	if len(got) != 2 || got[0].ID != inflight || got[1].ID != above.ID {
		t.Fatalf("after the commit: %+v", got)
	}

	// A rolled-back insert leaves a gap no row will fill.
	restore := pgstore.SetAuditSettle(200 * time.Millisecond)
	defer restore()
	tx2, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lost int64
	if err := tx2.QueryRow(ctx, `INSERT INTO audit_events (actor, action, detail) VALUES ('system', 'rolled.back', 'x') RETURNING id`).Scan(&lost); err != nil {
		t.Fatal(err)
	}
	_ = tx2.Rollback(ctx)
	next := &store.AuditEvent{Actor: "admin", Action: "user.create", Detail: "after the gap"}
	if err := st.AppendAudit(ctx, next); err != nil {
		t.Fatal(err)
	}
	if got, _ = st.ListAuditAfter(ctx, above.ID, 100); len(got) != 0 {
		t.Fatalf("passed a fresh gap at %d: %+v", lost, got)
	}
	time.Sleep(400 * time.Millisecond)
	if got, _ = st.ListAuditAfter(ctx, above.ID, 100); len(got) != 1 || got[0].ID != next.ID {
		t.Fatalf("a settled gap still blocks: %+v", got)
	}
}
