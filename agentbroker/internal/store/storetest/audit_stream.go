package storetest

import (
	"context"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testAuditStream proves the forward reader the SIEM export walks (Phase 39):
// oldest first after a cursor, bounded by the page, empty past the head, and a
// backlog that counts what is left (capped) beside the head id.
func testAuditStream(t *testing.T, st store.Store) {
	ctx := context.Background()
	if rows, head, err := st.AuditBacklog(ctx, 0, 100); err != nil || rows != 0 || head != 0 {
		t.Fatalf("empty trail: rows=%d head=%d err=%v", rows, head, err)
	}
	if evs, err := st.ListAuditAfter(ctx, 0, 10); err != nil || len(evs) != 0 {
		t.Fatalf("empty trail: %v %v", evs, err)
	}
	var ids []int64
	for i, a := range []string{"target.create", "agent.create", "grant.create", "broker.tool_call.executed", "auth.denied"} {
		ev := &store.AuditEvent{Actor: "admin", Action: a, Detail: "n:" + string(rune('a'+i))}
		must(t, st.AppendAudit(ctx, ev))
		ids = append(ids, ev.ID)
	}
	all, err := st.ListAuditAfter(ctx, 0, 100)
	must(t, err)
	if len(all) != 5 {
		t.Fatalf("want 5 rows, got %d", len(all))
	}
	for i, e := range all {
		if e.ID != ids[i] || e.Action == "" || e.TS.IsZero() {
			t.Fatalf("row %d: %+v (want id %d), oldest first with every field", i, e, ids[i])
		}
	}
	if all[3].Action != "broker.tool_call.executed" || all[3].Detail != "n:d" || all[3].Actor != "admin" {
		t.Fatalf("fields: %+v", all[3])
	}
	after, err := st.ListAuditAfter(ctx, ids[1], 100)
	must(t, err)
	if len(after) != 3 || after[0].ID != ids[2] || after[2].ID != ids[4] {
		t.Fatalf("after the second row: %+v", after)
	}
	page, err := st.ListAuditAfter(ctx, ids[0], 2)
	must(t, err)
	if len(page) != 2 || page[0].ID != ids[1] || page[1].ID != ids[2] {
		t.Fatalf("a page of two after the first: %+v", page)
	}
	if past, _ := st.ListAuditAfter(ctx, ids[4], 100); len(past) != 0 {
		t.Fatalf("nothing after the head: %+v", past)
	}
	// A non-positive limit is the default page, as for ListAudit.
	if def, _ := st.ListAuditAfter(ctx, 0, 0); len(def) != 5 {
		t.Fatalf("default page: %d rows", len(def))
	}
	rows, head, err := st.AuditBacklog(ctx, 0, 100)
	must(t, err)
	if rows != 5 || head != ids[4] {
		t.Fatalf("backlog from 0: rows=%d head=%d", rows, head)
	}
	if rows, head, _ = st.AuditBacklog(ctx, ids[1], 100); rows != 3 || head != ids[4] {
		t.Fatalf("backlog after the second: rows=%d head=%d", rows, head)
	}
	if rows, _, _ = st.AuditBacklog(ctx, 0, 2); rows != 2 {
		t.Fatalf("backlog capped at 2: %d", rows)
	}
	if rows, head, _ = st.AuditBacklog(ctx, ids[4], 100); rows != 0 || head != ids[4] {
		t.Fatalf("backlog at the head: rows=%d head=%d", rows, head)
	}
	if rows, _, _ = st.AuditBacklog(ctx, 0, 0); rows != 0 {
		t.Fatalf("a zero cap counts nothing: %d", rows)
	}
}
