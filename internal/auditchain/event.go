package auditchain

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Event is one row of a chain (PAMv2's Phase 6: the agent broker's chain
// event, now the library's). HMAC covers the previous row's HMAC and this
// row's semantic content; TS is recorded but not covered, so a
// timestamp-precision round-trip through a database cannot break the chain.
type Event struct {
	ID         int64     `json:"id"`
	TS         time.Time `json:"ts"`
	Actor      string    `json:"actor"`        // who acted: the agent
	OnBehalfOf string    `json:"on_behalf_of"` // its accountable owner
	Action     string    `json:"action"`
	Detail     string    `json:"detail"`
	Scope      string    `json:"scope"`
	// SessionID and Client are the run (an MCP session) and the declared
	// software. They index a run for reconstruction and are covered by the
	// HMAC whenever set (see mac).
	SessionID string `json:"session_id,omitempty"`
	Client    string `json:"client,omitempty"`
	PrevHash  []byte `json:"-"`    // previous row's HMAC; derivable, not exposed
	HMAC      []byte `json:"hmac"` // HMAC-SHA256(key, prev || canonical(event))
}

// Store is where a chain's rows live: an append that reads the head under the
// store's own lock and links the new row to it, the rows after an id in id
// order, and the head.
type Store interface {
	AppendChainLinked(ctx context.Context, link func(head *Event) Event) (Event, error)
	ListChainAfter(ctx context.Context, afterID int64, limit int) ([]Event, error)
	GetChainHead(ctx context.Context) (*Event, error)
}

// Anchored is a store whose chain may have been cut behind an anchor (PAMv2's
// Phase 17): the rows through ThroughID were archived and deleted, and Head is
// the HMAC of the last of them. A store that does not implement it, or has no
// anchor, verifies from the first row as before.
type Anchored interface {
	ChainAnchor(ctx context.Context) (throughID int64, head []byte, ok bool, err error)
}

// ActionTrailCut is the row a cut appends before it deletes anything, naming
// its anchor: Verify accepts an anchor only when a verified row of the chain
// names it, so the anchor is as tamper-evident as the rows it replaces.
const ActionTrailCut = "audit.trail_cut"

// CutDetail is the detail of the ActionTrailCut row for an anchor, the
// archive it was cut behind first: "through:<id> head:<hex> …".
func CutDetail(throughID int64, head []byte, rest string) string {
	d := fmt.Sprintf("through:%d head:%s", throughID, hex.EncodeToString(head))
	if rest != "" {
		d += " " + rest
	}
	return d
}

// namesAnchor reports whether a cut row's detail names this anchor.
func namesAnchor(detail string, throughID int64, head []byte) bool {
	want := fmt.Sprintf("through:%d head:%s", throughID, hex.EncodeToString(head))
	return detail == want || strings.HasPrefix(detail, want+" ")
}
