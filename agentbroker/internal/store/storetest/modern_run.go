package storetest

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testModernRun (Phase 55): a static key's modern run is kept while it is
// touched within the idle time, starts afresh after it, is one run for
// touches that race, is apart from every other key's, and is swept once idle.
func testModernRun(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	idle := 30 * time.Minute
	touch := func(key, fresh string, at time.Time) string {
		t.Helper()
		run, err := st.TouchModernRun(ctx, key, fresh, at, idle)
		must(t, err)
		return run
	}
	if run := touch("k1", "run-1", now); run != "run-1" {
		t.Fatalf("a first touch is in %q, not the fresh run", run)
	}
	// Within the idle time, measured from the LAST touch, the run holds.
	if run := touch("k1", "run-2", now.Add(20*time.Minute)); run != "run-1" {
		t.Fatalf("a touch within the idle time moved to %q", run)
	}
	if run := touch("k1", "run-3", now.Add(45*time.Minute)); run != "run-1" {
		t.Fatalf("a touch within the idle time of the previous touch moved to %q", run)
	}
	// Another key is another run.
	if run := touch("k2", "run-k2", now); run != "run-k2" {
		t.Fatalf("another key is in %q", run)
	}
	// A touch older than the last one does not move the last one back: 25
	// minutes after the touch at 45, and 40 after the late one at 30, the run
	// still holds.
	if run := touch("k1", "run-4", now.Add(30*time.Minute)); run != "run-1" {
		t.Fatalf("a late touch moved to %q", run)
	}
	if run := touch("k1", "run-4b", now.Add(70*time.Minute)); run != "run-1" {
		t.Fatalf("a late touch moved the last touch back: %q", run)
	}
	// Idle for exactly the idle time, the run is cut.
	if run := touch("k1", "run-5", now.Add(70*time.Minute+idle)); run != "run-5" {
		t.Fatalf("a touch after the idle time stayed in %q", run)
	}
	if run := touch("k1", "run-6", now.Add(71*time.Minute+idle)); run != "run-5" {
		t.Fatalf("the new run did not hold: %q", run)
	}
	// Touches that race agree on one run.
	var wg sync.WaitGroup
	runs := make([]string, 8)
	for i := range runs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, err := st.TouchModernRun(ctx, "k3", fmt.Sprintf("race-%d", i), now, idle)
			if err != nil {
				t.Error(err)
			}
			runs[i] = r
		}(i)
	}
	wg.Wait()
	for _, r := range runs {
		if r != runs[0] {
			t.Fatalf("racing touches disagree: %v", runs)
		}
	}
	// The sweep removes the runs idle since before its cut, and counts them.
	n, err := st.SweepModernRuns(ctx, now.Add(time.Minute))
	must(t, err)
	if n != 2 { // k2 and k3; k1 was touched later
		t.Fatalf("swept %d runs, want 2", n)
	}
	if run := touch("k2", "run-k2-again", now.Add(2*time.Minute)); run != "run-k2-again" {
		t.Fatalf("a swept run came back as %q", run)
	}
	if run := touch("k1", "run-7", now.Add(72*time.Minute+idle)); run != "run-5" {
		t.Fatalf("the sweep took a live run: %q", run)
	}
}
