package storetest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testRunStop (Phase 57): a run is stopped once, and read back as stopped.
func testRunStop(t *testing.T, st store.Store) {
	ctx := context.Background()
	wantErr(t, func() error { _, err := st.GetStoppedRun(ctx, "run.a"); return err }(), store.ErrNotFound)
	r := &store.StoppedRun{RunID: "run.a", StoppedBy: "bob", Reason: "exfiltrating"}
	must(t, st.StopRun(ctx, r))
	if r.StoppedAt.IsZero() {
		t.Fatal("no stop time")
	}
	wantErr(t, st.StopRun(ctx, &store.StoppedRun{RunID: "run.a", StoppedBy: "eve", Reason: "again"}), store.ErrConflict)
	got, err := st.GetStoppedRun(ctx, "run.a")
	must(t, err)
	if got.StoppedBy != "bob" || got.Reason != "exfiltrating" {
		t.Fatalf("read back %+v", got)
	}
	wantErr(t, func() error { _, err := st.GetStoppedRun(ctx, "run.b"); return err }(), store.ErrNotFound)
	time.Sleep(2 * time.Millisecond) // a later stop, by the clock both stores keep
	must(t, st.StopRun(ctx, &store.StoppedRun{RunID: "sess-c", StoppedBy: "bob", Reason: "later"}))
	list, err := st.ListStoppedRuns(ctx)
	must(t, err)
	if len(list) != 2 || list[0].RunID != "sess-c" || list[1].RunID != "run.a" {
		t.Fatalf("listed %+v", list)
	}
	must(t, st.UnstopRun(ctx, "sess-c"))
	wantErr(t, st.UnstopRun(ctx, "sess-c"), store.ErrNotFound)
	if list, _ := st.ListStoppedRuns(ctx); len(list) != 1 {
		t.Fatalf("after taking one back: %+v", list)
	}
}

// testSignals (Phase 57): a revocation moves only forward, a disabled
// subject can be enabled, a purged one cannot, and a SET is spent once by
// its jti, per issuer, even when replicas race.
func testSignals(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	const iss = "https://idp.example"
	wantErr(t, func() error { _, err := st.GetSubjectSignal(ctx, iss, "dana"); return err }(), store.ErrNotFound)
	must(t, st.RevokeSubjectBefore(ctx, iss, "dana", now))
	must(t, st.RevokeSubjectBefore(ctx, iss, "dana", now.Add(-time.Hour))) // an older event does not move it back
	g, err := st.GetSubjectSignal(ctx, iss, "dana")
	must(t, err)
	if g.NotBefore == nil || !g.NotBefore.Equal(now) || g.Disabled || g.Purged {
		t.Fatalf("after revocations: %+v", g)
	}
	if !g.Refuses(now.Add(-time.Second)) || g.Refuses(now.Add(time.Second)) || !g.Refuses(time.Time{}) {
		t.Fatal("not_before refuses the wrong tokens")
	}
	must(t, st.RevokeSubjectBefore(ctx, iss, "dana", now.Add(time.Minute)))
	if g, _ := st.GetSubjectSignal(ctx, iss, "dana"); !g.NotBefore.Equal(now.Add(time.Minute)) {
		t.Fatalf("a later revocation did not move it: %v", g.NotBefore)
	}
	// Another issuer's dana is someone else.
	wantErr(t, func() error { _, err := st.GetSubjectSignal(ctx, "https://other.example", "dana"); return err }(), store.ErrNotFound)

	must(t, st.SetSubjectDisabled(ctx, iss, "erin", true))
	if g, _ := st.GetSubjectSignal(ctx, iss, "erin"); !g.Disabled || !g.Refuses(now.Add(time.Hour)) {
		t.Fatalf("disabled: %+v", g)
	}
	must(t, st.SetSubjectDisabled(ctx, iss, "erin", false))
	if g, _ := st.GetSubjectSignal(ctx, iss, "erin"); g.Disabled || g.Refuses(now) {
		t.Fatalf("enabled: %+v", g)
	}
	must(t, st.PurgeSubject(ctx, iss, "erin"))
	must(t, st.SetSubjectDisabled(ctx, iss, "erin", false))
	if g, _ := st.GetSubjectSignal(ctx, iss, "erin"); !g.Purged || !g.Refuses(now.Add(time.Hour)) {
		t.Fatalf("a purged subject came back: %+v", g)
	}

	must(t, st.SpendSET(ctx, iss, "jti-1", now))
	wantErr(t, st.SpendSET(ctx, iss, "jti-1", now), store.ErrConflict)
	must(t, st.SpendSET(ctx, "https://other.example", "jti-1", now)) // per issuer
	must(t, st.ForgetSET(ctx, "https://other.example", "jti-1"))
	wantErr(t, st.ForgetSET(ctx, "https://other.example", "jti-1"), store.ErrNotFound)
	must(t, st.SpendSET(ctx, "https://other.example", "jti-1", now)) // given back, spendable once more
	var wg sync.WaitGroup
	wins := make(chan bool, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			wins <- st.SpendSET(ctx, iss, "jti-race", now) == nil
		}()
	}
	wg.Wait()
	close(wins)
	n := 0
	for w := range wins {
		if w {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d racing spends won", n)
	}
	gone, err := st.SweepSpentSETs(ctx, now.Add(time.Second))
	must(t, err)
	if gone != 3 {
		t.Fatalf("swept %d, want 3", gone)
	}
	must(t, st.SpendSET(ctx, iss, "jti-1", now.Add(2*time.Second))) // forgotten, so spendable again
}
