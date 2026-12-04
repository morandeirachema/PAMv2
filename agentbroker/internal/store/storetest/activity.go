package storetest

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testActivity (Phase 59): a period of the chain reads back by time, from its
// start up to and not including its end, by id, page by page after a cursor.
func testActivity(t *testing.T, st store.Store) {
	ctx := context.Background()
	var evs []store.ChainEvent
	for i := 0; i < 4; i++ {
		ev, err := st.AppendChainLinked(ctx, func(*store.ChainEvent) store.ChainEvent {
			return store.ChainEvent{Actor: "bot", Action: "a", Detail: fmt.Sprint(i), HMAC: []byte{byte(i + 1)}}
		})
		must(t, err)
		evs = append(evs, ev)
		time.Sleep(3 * time.Millisecond)
	}
	since, until := evs[1].TS, evs[3].TS
	got, err := st.ListChainBetween(ctx, since, until, 0, 0)
	must(t, err)
	if len(got) != 2 || got[0].ID != evs[1].ID || got[1].ID != evs[2].ID || got[0].Detail != "1" {
		t.Fatalf("the period [1, 3) read back %+v", got)
	}
	page, err := st.ListChainBetween(ctx, since, until, 0, 1)
	must(t, err)
	if len(page) != 1 || page[0].ID != evs[1].ID {
		t.Fatalf("the first page: %+v", page)
	}
	next, err := st.ListChainBetween(ctx, since, until, page[0].ID, 1)
	must(t, err)
	if len(next) != 1 || next[0].ID != evs[2].ID {
		t.Fatalf("the second page: %+v", next)
	}
	if rest, _ := st.ListChainBetween(ctx, since, until, evs[2].ID, 0); len(rest) != 0 {
		t.Fatalf("past the period's last row: %+v", rest)
	}
	if none, _ := st.ListChainBetween(ctx, until, until, 0, 0); len(none) != 0 {
		t.Fatalf("an empty period: %+v", none)
	}
	if all, _ := st.ListChainBetween(ctx, evs[0].TS, evs[3].TS.Add(time.Millisecond), evs[0].ID-1, 0); len(all) != 4 {
		t.Fatalf("the whole period: %d rows", len(all))
	}
}

// testUsage (Phase 59): the first call of a tool on a target by an agent is
// told first, once, even when racing; later ones count and move the last use
// forward only.
func testUsage(t *testing.T, st store.Store) {
	ctx := context.Background()
	t0 := time.Now().UTC().Truncate(time.Millisecond)
	first, err := st.NoteUse(ctx, "bot", "ssh_exec", "prd", t0)
	must(t, err)
	if !first {
		t.Fatal("the first use was not told first")
	}
	for i, c := range []struct {
		agent, tool, target string
		first               bool
	}{
		{"bot", "ssh_exec", "prd", false},
		{"bot", "ssh_exec", "stg", true},
		{"bot", "db_query", "prd", true},
		{"rogue", "ssh_exec", "prd", true},
		{"bot", "list_targets", "", true},
		{"bot", "list_targets", "", false},
	} {
		got, err := st.NoteUse(ctx, c.agent, c.tool, c.target, t0.Add(time.Duration(i+1)*time.Minute))
		must(t, err)
		if got != c.first {
			t.Fatalf("%+v told first=%t", c, got)
		}
	}
	// An earlier time does not move the last use back.
	_, err = st.NoteUse(ctx, "bot", "ssh_exec", "prd", t0.Add(-time.Hour))
	must(t, err)
	var wg sync.WaitGroup
	firsts := make(chan bool, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f, err := st.NoteUse(ctx, "bot", "k8s_get", "cluster", t0); err == nil && f {
				firsts <- true
			}
		}()
	}
	wg.Wait()
	close(firsts)
	if n := len(firsts); n != 1 {
		t.Fatalf("%d racing calls were told first", n)
	}
	got, err := st.ListUsage(ctx, "bot")
	must(t, err)
	if len(got) != 5 {
		t.Fatalf("bot's usage: %+v", got)
	}
	var prd store.Usage
	for _, u := range got {
		if u.Tool == "ssh_exec" && u.Target == "prd" {
			prd = u
		}
	}
	if prd.Calls != 3 || !prd.FirstAt.Equal(t0) || !prd.LastAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("bot on prd: %+v", prd)
	}
	if got[0].Tool != "db_query" || got[len(got)-1].Tool != "ssh_exec" || got[len(got)-1].Target != "stg" {
		t.Fatalf("not by tool then target: %+v", got)
	}
	if none, err := st.ListUsage(ctx, "nobody"); err != nil || len(none) != 0 {
		t.Fatalf("an agent that used nothing: %v %v", none, err)
	}
}
