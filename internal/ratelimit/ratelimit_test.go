package ratelimit

import (
	"sync"
	"testing"
	"time"
)

// TestLimiter verifies per-key throttling: events within the budget are allowed,
// the next is denied, a different key has its own budget, and the window resets.
func TestLimiter(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := New(3)
	l.SetClock(func() time.Time { return now })

	for i := 0; i < 3; i++ {
		if !l.Allow("10.0.0.1") {
			t.Fatalf("event %d should be allowed within budget", i+1)
		}
	}
	if l.Allow("10.0.0.1") {
		t.Fatal("4th event from the same key should be denied")
	}
	if !l.Allow("10.0.0.2") {
		t.Fatal("a different key should have its own budget")
	}
	// After the window elapses, the budget refreshes and stale keys are swept.
	now = now.Add(61 * time.Second)
	if !l.Allow("10.0.0.1") {
		t.Fatal("event after the window resets should be allowed")
	}
}

// TestLimiterDisabled confirms perMin<=0 and a nil limiter never throttle.
func TestLimiterDisabled(t *testing.T) {
	l := New(0)
	for i := 0; i < 1000; i++ {
		if !l.Allow("k") {
			t.Fatal("a disabled limiter must always allow")
		}
	}
	var nilL *Limiter
	if !nilL.Allow("k") {
		t.Fatal("a nil limiter must always allow")
	}
}

// TestLimiterConcurrent runs Allow from many goroutines to shake out races under
// the -race detector (the map and window are mutex-guarded).
func TestLimiterConcurrent(t *testing.T) {
	l := New(100)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				l.Allow("shared-key")
			}
		}()
	}
	wg.Wait()
}

// TestLimiterWindow is the agent broker's case (PAMv2's Phase 8, from
// internal/agents/ratelimit): a window of any length ends at its reset
// instant, stale keys are swept when it does, and Exceeded counts nothing
// while it reports a key whose window is used up.
func TestLimiterWindow(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewWindow(2, time.Minute)
	l.SetClock(func() time.Time { return now })
	for i := 0; i < 2; i++ {
		if !l.Allow("a") {
			t.Fatalf("call %d refused inside the window", i)
		}
	}
	if l.Allow("a") {
		t.Fatal("third call allowed in a window of 2")
	}
	if !l.Allow("b") {
		t.Fatal("keys are independent")
	}
	now = now.Add(time.Minute)
	if !l.Allow("a") {
		t.Fatal("window did not reset at its end")
	}
	if len(l.hits) != 1 {
		t.Fatalf("stale windows not swept: %d", len(l.hits))
	}
	if l.Exceeded("a") {
		t.Fatal("fresh window exceeded")
	}
	for i := 0; i < 2; i++ {
		l.Allow("a")
	}
	if !l.Exceeded("a") || l.Exceeded("b") {
		t.Fatal("exceeded after the window is used up, only for that key")
	}
	if !l.Exceeded("a") || l.Allow("a") {
		t.Fatal("Exceeded counted, or the used-up window let one more in")
	}
	now = now.Add(time.Minute)
	if l.Exceeded("a") {
		t.Fatal("still exceeded after the window ended")
	}
	short := NewWindow(1, time.Second)
	short.SetClock(func() time.Time { return now })
	short.Allow("k")
	now = now.Add(time.Second)
	if !short.Allow("k") {
		t.Fatal("a one-second window did not reset after a second")
	}
	var off *Limiter
	if off.Exceeded("x") || NewWindow(0, time.Minute).Exceeded("x") {
		t.Fatal("a nil or disabled limiter is never exceeded")
	}
	if !off.Allow("x") || !NewWindow(0, time.Minute).Allow("x") {
		t.Fatal("disabled limiter must allow")
	}
}
