package store

import (
	"context"
	"time"
)

// ModernRunStore keeps the runs of modern MCP requests made with a credential
// that does not end (Phase 55). A request of the 2026-07-28 revision has no
// session, so its run is keyed by the credential it was made with: a token's
// run lasts as long as the token and needs nothing kept, but a static key
// does not expire on its own, so its run is the key and the client it
// declares, cut when neither is seen for an idle time. Key is a digest of
// that pair, never the key; Run the run's name in every row.
type ModernRunStore interface {
	// TouchModernRun returns the run key is in at now: the run it was in when
	// last touched, if that was less than idle ago, or else fresh, which it is
	// in from now on. Concurrent touches of one key agree on one run.
	TouchModernRun(ctx context.Context, key, fresh string, now time.Time, idle time.Duration) (string, error)
	// SweepModernRuns deletes the runs last touched before `before` and
	// counts them.
	SweepModernRuns(ctx context.Context, before time.Time) (int, error)
}
