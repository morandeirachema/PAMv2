// Package risk scores an agent from what the record already says about it
// (Phase 24). Nothing here is a model: the score is a weighted count of the
// refusals, denials, blocked commands and redactions attributed to the agent
// over a rolling window, read from the audit chain and the primary trail by
// actor, so every point can be traced to the rows that produced it. The weight
// table is the whole contract and lives in one place; the levels are three
// fixed thresholds. The api package turns a score over an operator's threshold
// into a suspension; this package only counts.
package risk

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Levels. A score under ElevatedAt is low, under HighAt elevated, else high.
const (
	LevelLow      = "low"
	LevelElevated = "elevated"
	LevelHigh     = "high"
	ElevatedAt    = 10
	HighAt        = 30
)

// Counter is the slice of the store the score reads: the chain (verdicts) and
// the primary trail (the api layer's refusals), both counted by actor.
type Counter interface {
	CountChainActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error)
	CountAuditActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error)
}

// Signal is one action's contribution: Count rows at Weight each.
type Signal struct {
	Action string `json:"action"`
	Weight int    `json:"weight"`
	Count  int    `json:"count"`
	Points int    `json:"points"`
}

// Report is an agent's score over the window starting at Since. Signals holds
// only the actions that occurred, highest points first.
type Report struct {
	Agent   string    `json:"agent"`
	Level   string    `json:"level"`
	Score   int       `json:"score"`
	Since   time.Time `json:"since"`
	Signals []Signal  `json:"signals"`
}

// Source says which record a weight counts from.
type Source string

// The two records a signal is counted from.
const (
	Chain Source = "chain"
	Trail Source = "trail"
)

// Weight is one row of the weight table.
type Weight struct {
	Action string `json:"action"`
	Source Source `json:"source"`
	Weight int    `json:"weight"`
}

// weights is the contract: every action the score reads, where it is counted
// from, and what one occurrence is worth. Chain `denied` includes a human's
// denial of a parked call (Phase 4 writes it under the agent). Nothing is
// inferred from detail text; each count is by actor and action.
var weights = []Weight{
	{store.ActionToolCallDenied, Chain, 2},
	{store.ActionToolCallFailed, Chain, 1},
	{store.ActionCommandBlocked, Trail, 5},
	// Phase 33: http_call's twin of a blocked command, worth the same.
	{store.ActionHTTPBlocked, Trail, 5},
	// Phase 40: a k8s_* call outside the grant's namespaces, worth the same.
	{store.ActionK8sBlocked, Trail, 5},
	{store.ActionRateLimited, Trail, 3},
	{store.ActionBudgetExhausted, Trail, 5},
	{store.ActionResultRedacted, Trail, 4},
	// Phase 59: a tool used on a target for the first time, past the
	// agent's learning period. Drift, not misbehaviour: worth a little.
	{store.ActionAgentFirstUse, Trail, 2},
}

// Weights returns a copy of the weight table (for documentation and tests).
func Weights() []Weight { return append([]Weight(nil), weights...) }

// LevelOf maps a score to its level.
func LevelOf(score int) string {
	switch {
	case score >= HighAt:
		return LevelHigh
	case score >= ElevatedAt:
		return LevelElevated
	}
	return LevelLow
}

// Score computes the agent's report over [since, now]. A count that cannot be
// read is an error, never a zero: a silent zero would read as "clean".
func Score(ctx context.Context, st Counter, agent string, since time.Time) (Report, error) {
	rep := Report{Agent: agent, Level: LevelLow, Since: since.UTC(), Signals: []Signal{}}
	for _, w := range weights {
		var n int
		var err error
		switch w.Source {
		case Chain:
			n, err = st.CountChainActions(ctx, agent, []string{w.Action}, since)
		default:
			n, err = st.CountAuditActions(ctx, agent, []string{w.Action}, since)
		}
		if err != nil {
			return Report{}, fmt.Errorf("risk: counting %s for %s: %w", w.Action, agent, err)
		}
		if n == 0 {
			continue
		}
		rep.Signals = append(rep.Signals, Signal{Action: w.Action, Weight: w.Weight, Count: n, Points: n * w.Weight})
		rep.Score += n * w.Weight
	}
	sort.SliceStable(rep.Signals, func(i, j int) bool { return rep.Signals[i].Points > rep.Signals[j].Points })
	rep.Level = LevelOf(rep.Score)
	return rep, nil
}
