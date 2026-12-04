package store

import (
	"context"
	"time"
)

// ActivityStore reads the chain by period (Phase 59).
type ActivityStore interface {
	// ListChainBetween returns up to limit events with since <= TS < until
	// and ID > afterID, by ID: the activity map pages a period with it.
	// limit <= 0 returns all.
	ListChainBetween(ctx context.Context, since, until time.Time, afterID int64, limit int) ([]ChainEvent, error)
}

// Usage is what one agent did with one tool on one target, over all time.
type Usage struct {
	Agent   string    `json:"agent"`
	Tool    string    `json:"tool"`
	Target  string    `json:"target,omitempty"`
	FirstAt time.Time `json:"first_at"`
	LastAt  time.Time `json:"last_at"`
	Calls   int64     `json:"calls"`
}

// UsageStore keeps what each agent has used (Phase 59).
type UsageStore interface {
	// NoteUse records one executed call of tool on target by agent at at,
	// and reports whether it is the first ever for that triple; two racing
	// first calls are told so once.
	NoteUse(ctx context.Context, agent, tool, target string, at time.Time) (first bool, err error)
	// ListUsage returns an agent's usage, by tool then target.
	ListUsage(ctx context.Context, agent string) ([]Usage, error)
}
