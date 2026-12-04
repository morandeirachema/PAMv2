package storetest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testApprovalLinks covers the Phase 38 decision links: insert-once by JTI,
// peek as the one definition of spendable (unknown, expired and spent are the
// same ErrNotFound), a spend that exactly one of many concurrent callers wins,
// deletion by call and a sweep of the expired.
func testApprovalLinks(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC()
	_, err := st.PeekApprovalLink(ctx, "nope", now)
	wantErr(t, err, store.ErrNotFound)

	l := &store.ApprovalLink{JTI: "j1", CallID: "c1", Approver: "bob", ExpiresAt: now.Add(time.Hour)}
	must(t, st.CreateApprovalLink(ctx, l))
	if l.CreatedAt.IsZero() {
		t.Fatal("created_at not assigned")
	}
	wantErr(t, st.CreateApprovalLink(ctx, &store.ApprovalLink{JTI: "j1", CallID: "c9", Approver: "eve", ExpiresAt: now.Add(time.Hour)}), store.ErrConflict)
	got, err := st.PeekApprovalLink(ctx, "j1", now)
	must(t, err)
	if got.CallID != "c1" || got.Approver != "bob" || got.UsedAt != nil || got.ExpiresAt.Sub(l.ExpiresAt).Abs() > time.Microsecond {
		t.Fatalf("read back: %+v", got)
	}
	// Past its expiry a link is gone for peek and spend alike, before any sweep.
	_, err = st.PeekApprovalLink(ctx, "j1", now.Add(2*time.Hour))
	wantErr(t, err, store.ErrNotFound)
	_, err = st.ConsumeApprovalLink(ctx, "j1", now.Add(2*time.Hour))
	wantErr(t, err, store.ErrNotFound)

	// Twenty spenders at once: one wins, every other sees ErrNotFound.
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c, err := st.ConsumeApprovalLink(ctx, "j1", now); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
				if c.CallID != "c1" || c.Approver != "bob" || c.UsedAt == nil {
					t.Errorf("spend returned %+v", c)
				}
			} else if err != store.ErrNotFound {
				t.Errorf("losing spend: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d spends won, want exactly 1", wins)
	}
	_, err = st.PeekApprovalLink(ctx, "j1", now)
	wantErr(t, err, store.ErrNotFound) // spent reads as absent

	must(t, st.CreateApprovalLink(ctx, &store.ApprovalLink{JTI: "j2", CallID: "c2", Approver: "bob", ExpiresAt: now.Add(time.Hour)}))
	must(t, st.CreateApprovalLink(ctx, &store.ApprovalLink{JTI: "j3", CallID: "c2", Approver: "dave", ExpiresAt: now.Add(time.Hour)}))
	must(t, st.CreateApprovalLink(ctx, &store.ApprovalLink{JTI: "j4", CallID: "c3", Approver: "bob", ExpiresAt: now.Add(-time.Minute)}))
	must(t, st.CreateApprovalLink(ctx, &store.ApprovalLink{JTI: "j5", CallID: "c3", Approver: "dave", ExpiresAt: now}))
	n, err := st.DeleteApprovalLinks(ctx, "c2")
	must(t, err)
	if n != 2 {
		t.Fatalf("deleted %d links of c2, want 2", n)
	}
	for _, j := range []string{"j2", "j3"} {
		_, err = st.PeekApprovalLink(ctx, j, now)
		wantErr(t, err, store.ErrNotFound)
	}
	n, err = st.SweepApprovalLinks(ctx, now)
	must(t, err)
	if n != 2 { // j4 and j5; j1 is spent but unexpired and stays until its own expiry
		t.Fatalf("swept %d, want 2 (the past one and the one expiring now)", n)
	}
	if n, _ := st.SweepApprovalLinks(ctx, now); n != 0 {
		t.Fatalf("second sweep removed %d", n)
	}
	if n, _ := st.DeleteApprovalLinks(ctx, "c1"); n != 1 {
		t.Fatalf("the spent, unexpired link of c1 should still be there to delete: %d", n)
	}
}
