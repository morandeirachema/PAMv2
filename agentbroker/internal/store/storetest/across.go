package storetest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testAcross (Phase 64): the state policy across calls keeps and reads. A
// budget counts to its limit and no further, per key and per window, also
// when a hundred callers race for the last ten uses; a run is tainted once
// and stays as it was first tainted; and the record is found by action, by
// run, by actor, by time and by what a row's detail holds, newest first.
func testAcross(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Hour)

	for i := 1; i <= 3; i++ {
		used, ok, err := st.SpendBudget(ctx, "rule:bot:restarts", now, 3)
		must(t, err)
		if !ok || used != i {
			t.Fatalf("use %d of 3: used %d ok %v", i, used, ok)
		}
	}
	for i := 0; i < 2; i++ {
		used, ok, err := st.SpendBudget(ctx, "rule:bot:restarts", now, 3)
		must(t, err)
		if ok || used != 3 {
			t.Fatalf("a use past the limit: used %d ok %v", used, ok)
		}
	}
	// Another key, and the next window of the same key, each start at one.
	for _, c := range []struct {
		key   string
		start time.Time
	}{{"rule:bot:other", now}, {"rule:other-bot:restarts", now}, {"rule:bot:restarts", now.Add(time.Hour)}} {
		if used, ok, err := st.SpendBudget(ctx, c.key, c.start, 3); err != nil || !ok || used != 1 {
			t.Fatalf("%s at %s: used %d ok %v %v", c.key, c.start, used, ok, err)
		}
	}
	if used, ok, err := st.SpendBudget(ctx, "rule:bot:none", now, 0); err != nil || ok || used != 0 {
		t.Fatalf("a budget of none: used %d ok %v %v", used, ok, err)
	}
	// A hundred callers, ten uses.
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := st.SpendBudget(ctx, "tool:bot:ssh_exec", now, 10)
			if err != nil {
				t.Error(err)
			}
			if ok {
				mu.Lock()
				won++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if won != 10 {
		t.Fatalf("%d of a hundred racing uses were within a limit of ten", won)
	}
	// Old windows are forgotten, and counted again from one.
	n, err := st.SweepBudgets(ctx, now.Add(30*time.Minute))
	must(t, err)
	if n != 4 { // the four keys counted in the first window; a budget of none made no window
		t.Fatalf("swept %d windows, want 4", n)
	}
	if used, ok, _ := st.SpendBudget(ctx, "rule:bot:restarts", now, 3); !ok || used != 1 {
		t.Fatalf("a swept window: used %d ok %v", used, ok)
	}
	if used, ok, _ := st.SpendBudget(ctx, "rule:bot:restarts", now.Add(time.Hour), 3); !ok || used != 2 {
		t.Fatalf("the window the sweep left: used %d ok %v", used, ok)
	}

	// Taint: once, and the first stays.
	wantErr(t, func() error { _, err := st.GetRunTaint(ctx, "run-1"); return err }(), store.ErrNotFound)
	first, err := st.TaintRun(ctx, &store.RunTaint{RunID: "run-1", Agent: "bot", Tool: "notes__query", CallID: "c-1"})
	must(t, err)
	again, err := st.TaintRun(ctx, &store.RunTaint{RunID: "run-1", Agent: "bot", Tool: "http_call", CallID: "c-2"})
	must(t, err)
	if !first || again {
		t.Fatalf("tainting twice: first %v, again %v", first, again)
	}
	got, err := st.GetRunTaint(ctx, "run-1")
	must(t, err)
	if got.Tool != "notes__query" || got.CallID != "c-1" || got.Agent != "bot" || got.TaintedAt.IsZero() {
		t.Fatalf("the taint: %+v", got)
	}
	wantErr(t, func() error { _, err := st.GetRunTaint(ctx, "run-2"); return err }(), store.ErrNotFound)
	if n, err := st.SweepRunTaints(ctx, got.TaintedAt.Add(-time.Minute)); err != nil || n != 0 {
		t.Fatalf("a sweep before the taint: %d %v", n, err)
	}
	if n, err := st.SweepRunTaints(ctx, got.TaintedAt.Add(time.Minute)); err != nil || n != 1 {
		t.Fatalf("a sweep after the taint: %d %v", n, err)
	}
	wantErr(t, func() error { _, err := st.GetRunTaint(ctx, "run-1"); return err }(), store.ErrNotFound)

	// The record. Six rows; the store assigns ids and times.
	const requested, denied = "broker.tool_call.requested", "broker.tool_call.denied"
	var rows []store.ChainEvent
	for _, r := range []struct{ actor, action, detail, session string }{
		{"bot", requested, `call:c1 tool:"create_po" args_sha256:x user:"alice" session:"run-a"`, "run-a"},
		{"bot", denied, `call:c2 tool:"create_po" args_sha256:x user:"alice" session:"run-a"`, "run-a"},
		{"bot", requested, `call:c3 tool:"approve_po" args_sha256:x user:"bob" session:"run-a"`, "run-a"},
		{"other", requested, `call:c4 tool:"create_po" args_sha256:x user:"alice" session:"run-b"`, "run-b"},
		{"bot", requested, `call:c5 tool:"create_po" args_sha256:x session:"run-c"`, "run-c"},
		{"bot", requested, `call:c6 tool:"note" args:{"text"="\"tool:\\\"create_po\\\" user:\\\"alice\\\"\""} session:"run-a"`, "run-a"},
	} {
		ev, err := st.AppendChainLinked(ctx, func(h *store.ChainEvent) store.ChainEvent {
			// Linked as a chain row is: the store keeps no row without both.
			prev := []byte{}
			if h != nil {
				prev = h.HMAC
			}
			return store.ChainEvent{Actor: r.actor, OnBehalfOf: "olivia", Action: r.action, Detail: r.detail, SessionID: r.session, PrevHash: prev, HMAC: []byte{7}}
		})
		must(t, err)
		rows = append(rows, ev)
	}
	epoch := rows[0].TS.Add(-time.Hour)
	ids := func(q store.ChainQuery) []int64 {
		t.Helper()
		got, err := st.FindChain(ctx, q)
		must(t, err)
		if got == nil {
			t.Fatal("FindChain returned nil, not an empty list")
		}
		var out []int64
		for _, ev := range got {
			out = append(out, ev.ID)
		}
		return out
	}
	same := func(name string, got []int64, want ...int) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: rows %v, want %d of them", name, got, len(want))
		}
		for i, w := range want {
			if got[i] != rows[w].ID {
				t.Fatalf("%s: rows %v, want row %d at %d", name, got, w, i)
			}
		}
	}
	same("every request, newest first", ids(store.ChainQuery{Action: requested, Since: epoch}), 5, 4, 3, 2, 0)
	same("one run's", ids(store.ChainQuery{Action: requested, Since: epoch, SessionID: "run-a"}), 5, 2, 0)
	same("one actor's", ids(store.ChainQuery{Action: requested, Since: epoch, Actor: "other"}), 3)
	same("of a tool", ids(store.ChainQuery{Action: requested, Since: epoch, Contains: []string{`tool:"create_po"`}}), 4, 3, 0)
	same("of a tool, for a person", ids(store.ChainQuery{Action: requested, Since: epoch, Contains: []string{`tool:"create_po"`, ` user:"alice"`}}), 3, 0)
	same("of a tool, in a run", ids(store.ChainQuery{Action: requested, Since: epoch, SessionID: "run-a", Contains: []string{`tool:"create_po"`}}), 0)
	same("another action", ids(store.ChainQuery{Action: denied, Since: epoch}), 1)
	same("bounded", ids(store.ChainQuery{Action: requested, Since: epoch, Limit: 2}), 5, 4)
	same("nothing so recent", ids(store.ChainQuery{Action: requested, Since: rows[5].TS.Add(time.Hour)}))
	same("before a moment", ids(store.ChainQuery{Action: requested, Since: epoch, Before: rows[0].TS}))
	same("a fragment is not a pattern", ids(store.ChainQuery{Action: requested, Since: epoch, Contains: []string{`tool:"create%"`}}))
	same("nor is an underscore", ids(store.ChainQuery{Action: requested, Since: epoch, Contains: []string{`tool:"create.po"`}}))
	// A value that spells a field inside a quoted argument is escaped there,
	// so the fragment of the real field does not find it.
	for _, id := range ids(store.ChainQuery{Action: requested, Since: epoch, Contains: []string{`tool:"create_po"`}}) {
		if id == rows[5].ID {
			t.Fatal("a quoted argument was taken for the tool field")
		}
	}
}
