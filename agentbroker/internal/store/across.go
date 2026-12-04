package store

import (
	"context"
	"time"
)

// Phase 64 — policy across calls: what a decision reads and keeps beyond the
// call in front of it.

// RunTaint is a run that executed a tool whose output is untrusted: Tool and
// CallID are the first that did, Agent whose run it is.
type RunTaint struct {
	RunID     string    `json:"run"`
	Agent     string    `json:"agent"`
	Tool      string    `json:"tool"`
	CallID    string    `json:"call_id"`
	TaintedAt time.Time `json:"tainted_at"`
}

// ChainQuery selects chain rows for a rule that reads the record. Action is
// required; Actor and SessionID narrow when set; a row matches when its
// detail holds every one of Contains, which narrows the search and proves
// nothing by itself: the caller parses what comes back. Before, when set, is
// exclusive.
type ChainQuery struct {
	Action    string
	Actor     string
	SessionID string
	Since     time.Time
	Before    time.Time
	Contains  []string
	// Limit bounds the rows returned (64 when zero).
	Limit int
}

// DefaultChainQueryLimit is ChainQuery's limit when it names none.
const DefaultChainQueryLimit = 64

// AcrossStore is the state policy across calls needs.
type AcrossStore interface {
	// FindChain returns the rows matching q, newest first.
	FindChain(ctx context.Context, q ChainQuery) ([]ChainEvent, error)
	// SpendBudget counts one more use of key in the window that starts at
	// windowStart, unless limit uses are counted already. It reports the
	// count after it and whether this use was within the limit; the count
	// and the bound are one step, across replicas.
	SpendBudget(ctx context.Context, key string, windowStart time.Time, limit int) (used int, ok bool, err error)
	// SweepBudgets forgets the windows that started before a moment.
	SweepBudgets(ctx context.Context, before time.Time) (int, error)
	// TaintRun marks a run tainted. A run is tainted once: first reports
	// whether this call did it, and a later one changes nothing.
	TaintRun(ctx context.Context, t *RunTaint) (first bool, err error)
	// GetRunTaint is ErrNotFound for a run that is not tainted.
	GetRunTaint(ctx context.Context, runID string) (*RunTaint, error)
	// SweepRunTaints forgets the taint of runs tainted before a moment.
	SweepRunTaints(ctx context.Context, before time.Time) (int, error)
}
