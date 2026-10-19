package ratelimit

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := New(2, time.Minute)
	now := time.Unix(0, 0)
	l.now = func() time.Time { return now }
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
		t.Fatal("window did not reset")
	}
	if len(l.counts) != 1 {
		t.Fatalf("stale buckets not swept: %d", len(l.counts))
	}
	var off *Limiter
	if !off.Allow("x") || !New(0, time.Minute).Allow("x") {
		t.Fatal("disabled limiter must allow")
	}
}
