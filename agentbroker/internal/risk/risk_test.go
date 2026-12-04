package risk

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// fakeCounter answers fixed counts per (source, action) and can fail.
type fakeCounter struct {
	chain, trail map[string]int
	err          error
}

func (f fakeCounter) CountChainActions(_ context.Context, _ string, actions []string, _ time.Time) (int, error) {
	return f.chain[actions[0]], f.err
}

func (f fakeCounter) CountAuditActions(_ context.Context, _ string, actions []string, _ time.Time) (int, error) {
	return f.trail[actions[0]], f.err
}

func TestLevelBoundaries(t *testing.T) {
	for score, want := range map[int]string{0: LevelLow, 9: LevelLow, 10: LevelElevated, 29: LevelElevated, 30: LevelHigh, 1000: LevelHigh} {
		if got := LevelOf(score); got != want {
			t.Fatalf("level of %d: want %s, got %s", score, want, got)
		}
	}
}

func TestScoreWeightsAndOrder(t *testing.T) {
	// 3 denied (×2=6) + 1 blocked (×5=5) + 2 failed (×1=2) = 13 → elevated;
	// signals ordered by points: denied, blocked, failed.
	c := fakeCounter{
		chain: map[string]int{store.ActionToolCallDenied: 3, store.ActionToolCallFailed: 2},
		trail: map[string]int{store.ActionCommandBlocked: 1},
	}
	rep, err := Score(context.Background(), c, "bot", time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Score != 13 || rep.Level != LevelElevated || rep.Agent != "bot" {
		t.Fatalf("%+v", rep)
	}
	if len(rep.Signals) != 3 || rep.Signals[0].Action != store.ActionToolCallDenied || rep.Signals[1].Action != store.ActionCommandBlocked || rep.Signals[2].Action != store.ActionToolCallFailed {
		t.Fatalf("signals: %+v", rep.Signals)
	}
	if rep.Signals[0].Points != 6 || rep.Signals[0].Count != 3 || rep.Signals[0].Weight != 2 {
		t.Fatalf("signal: %+v", rep.Signals[0])
	}
	// A clean agent: low, no signals, an empty (not nil) slice for the JSON.
	clean, _ := Score(context.Background(), fakeCounter{}, "bot", time.Now())
	if clean.Score != 0 || clean.Level != LevelLow || clean.Signals == nil || len(clean.Signals) != 0 {
		t.Fatalf("%+v", clean)
	}
	// Every weight is positive and every action is a store constant, not a re-typed literal.
	if len(Weights()) != 9 {
		t.Fatalf("weights: %+v", Weights())
	}
	for _, w := range Weights() {
		if w.Weight <= 0 || w.Action == "" || (w.Source != Chain && w.Source != Trail) {
			t.Fatalf("bad weight row: %+v", w)
		}
	}
}

func TestScoreFailsLoud(t *testing.T) {
	boom := errors.New("store down")
	if _, err := Score(context.Background(), fakeCounter{err: boom}, "bot", time.Now()); !errors.Is(err, boom) {
		t.Fatalf("want the store error, got %v", err)
	}
}
