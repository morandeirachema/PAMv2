package auditchain

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// anchoredStore is a memStore whose oldest rows were cut behind an anchor.
type anchoredStore struct {
	*memStore
	through int64
	head    []byte
}

func (a *anchoredStore) ChainAnchor(context.Context) (int64, []byte, bool, error) {
	return a.through, a.head, a.through > 0, nil
}

// TestReachesAHeadKeptOutside is PAMv2's Phase 25 in the chain library: a
// deleted tail leaves a chain that still verifies, and a head kept outside is
// what says so. The chain reaches a head whose row it still holds; it does
// not once the tail is gone, nor when rows written after the deletion have
// taken the ids the head's floor would have passed; and a head from before a
// retention anchor is reached through the anchor.
func TestReachesAHeadKeptOutside(t *testing.T) {
	c, ms := newChain(t)
	ctx := context.Background()
	// Each row differs from every other: a row is its content chained to the
	// row before, so the same content after the same row is the same row.
	serial := 0
	add := func(n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			serial++
			if _, err := c.Append(ctx, Event{Actor: "dana", Action: "credential.reveal", Detail: fmt.Sprintf("target:db-01 n:%d", serial)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	reach := func(sh SignedHead) Reach {
		t.Helper()
		r, why, err := c.Reaches(ctx, sh)
		if err != nil || why == "" {
			t.Fatalf("Reaches: %q %v", why, err)
		}
		return r
	}
	empty, _ := c.Head(ctx)
	add(6)
	kept, _ := c.Head(ctx) // the head somebody exported, at row 6
	add(4)
	if got := reach(kept); got != Reached {
		t.Fatalf("a head the chain grew past: %s", got)
	}
	if got := reach(empty); got != Reached {
		t.Fatalf("a head of the empty chain: %s", got)
	}
	newest, _ := c.Head(ctx)

	// The four newest rows are deleted. The chain that is left verifies.
	ms.mu.Lock()
	ms.rows = ms.rows[:6]
	ms.mu.Unlock()
	if res, err := c.Verify(ctx, 0); err != nil || !res.OK {
		t.Fatalf("a chain with its tail deleted should still verify, which is the point: %+v %v", res, err)
	}
	if got := reach(newest); got != Unreached {
		t.Fatalf("the head of the deleted tail: %s, want unreached", got)
	}
	if got := reach(kept); got != Reached {
		t.Fatalf("a head from before the deletion: %s", got)
	}
	// Rows written after the deletion take the deleted ids here (a database's
	// sequence would skip them; both are caught). An id floor passes again,
	// and the row does not.
	add(5)
	if res, _ := c.Verify(ctx, newest.LastID); !res.OK || res.Truncated {
		t.Fatalf("the floor alone no longer sees the loss, which is why the row is compared: %+v", res)
	}
	if got := reach(newest); got != Unreached {
		t.Fatalf("after rows took the deleted ids: %s, want unreached", got)
	}
	// A head whose HMAC is not hex is an error, not an answer.
	if _, _, err := c.Reaches(ctx, SignedHead{LastID: 3, Head: "not hex"}); err == nil {
		t.Fatal("a head with no HMAC was answered")
	}

	// Retention cuts the oldest rows behind an anchor at row 8. A head from
	// before it is reached through the anchor; a head at the anchor must name
	// the anchor's HMAC.
	rows, _ := ms.ListChain(ctx, 0)
	at8 := c.SignAt(rows[7].ID, rows[7].HMAC)
	// An anchor no verified row names is not believed (the review of
	// 2026-12-16): whoever can write the database could otherwise delete the
	// tail and set the anchor past it.
	forged := &anchoredStore{memStore: &memStore{rows: append([]Event(nil), rows[8:]...)}, through: rows[7].ID, head: rows[7].HMAC}
	cf, err := New(c.key, c.signer(), forged)
	if err != nil {
		t.Fatal(err)
	}
	if got, detail, err := cf.Reaches(ctx, kept); err != nil || got != Unreached || !strings.Contains(detail, "not believed") {
		t.Fatalf("an anchor no cut row names: %s %q %v", got, detail, err)
	}
	// A real cut: the row that records it is chained, then the rows behind
	// the anchor are gone.
	if _, err := c.Append(ctx, Event{Actor: "system-retention", Action: ActionTrailCut, Detail: CutDetail(rows[7].ID, rows[7].HMAC, "")}); err != nil {
		t.Fatal(err)
	}
	after, _ := ms.ListChain(ctx, 0)
	cut := &anchoredStore{memStore: &memStore{rows: append([]Event(nil), after[8:]...)}, through: rows[7].ID, head: rows[7].HMAC}
	c2, err := New(c.key, c.signer(), cut)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		sh   SignedHead
		want Reach
	}{
		"a head from before the anchor":        {kept, ReachedCut},
		"a head at the anchor":                 {at8, ReachedCut},
		"a head at the anchor, another HMAC":   {SignedHead{LastID: at8.LastID, Head: kept.Head}, Unreached},
		"a head after the anchor":              {c.SignAt(rows[9].ID, rows[9].HMAC), Reached},
		"a head past the end of what was kept": {SignedHead{LastID: rows[len(rows)-1].ID + 3, Head: kept.Head}, Unreached},
	} {
		got, _, err := c2.Reaches(ctx, tc.sh)
		if err != nil || got != tc.want {
			t.Fatalf("%s: %s %v, want %s", name, got, err, tc.want)
		}
	}
}
