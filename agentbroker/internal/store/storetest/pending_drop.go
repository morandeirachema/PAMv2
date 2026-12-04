package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testPendingDrops (Phase 60): a per-call login is recorded once, listed
// oldest first, claimed for a retry by one replica at a time and not again
// until the retry interval passed, told why it failed, and forgotten once
// dropped.
func testPendingDrops(t *testing.T, st store.Store) {
	ctx := context.Background()
	a := &store.PendingDrop{TargetID: 3, CredentialID: 7, Login: "pam_aaaa1111", CallID: "aaaa1111"}
	must(t, st.AddPendingDrop(ctx, a))
	if a.ID == 0 || a.CreatedAt.IsZero() {
		t.Fatalf("added %+v", a)
	}
	wantErr(t, st.AddPendingDrop(ctx, &store.PendingDrop{TargetID: 3, CredentialID: 7, Login: "pam_aaaa1111", CallID: "x"}), store.ErrConflict)
	time.Sleep(2 * time.Millisecond)
	b := &store.PendingDrop{TargetID: 3, CredentialID: 7, Login: "pam_bbbb2222", CallID: "bbbb2222"}
	must(t, st.AddPendingDrop(ctx, b))
	list, err := st.ListPendingDrops(ctx)
	must(t, err)
	if len(list) != 2 || list[0].Login != "pam_aaaa1111" || list[1].Login != "pam_bbbb2222" || list[0].Attempts != 0 || list[0].LastTryAt != nil {
		t.Fatalf("listed %+v", list)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	must(t, st.ClaimPendingDrop(ctx, a.ID, now, now.Add(-5*time.Minute)))
	wantErr(t, st.ClaimPendingDrop(ctx, a.ID, now.Add(time.Minute), now.Add(-4*time.Minute)), store.ErrConflict)
	must(t, st.NotePendingDropFailed(ctx, a.ID, "the login is still connected"))
	must(t, st.ClaimPendingDrop(ctx, a.ID, now.Add(6*time.Minute), now.Add(time.Minute)))
	list, _ = st.ListPendingDrops(ctx)
	if list[0].Attempts != 2 || list[0].LastError != "the login is still connected" || list[0].LastTryAt == nil || !list[0].LastTryAt.Equal(now.Add(6*time.Minute)) {
		t.Fatalf("after two claims: %+v", list[0])
	}
	must(t, st.DeletePendingDrop(ctx, a.ID))
	wantErr(t, st.DeletePendingDrop(ctx, a.ID), store.ErrNotFound)
	wantErr(t, st.ClaimPendingDrop(ctx, a.ID, now, now), store.ErrNotFound)
	wantErr(t, st.NotePendingDropFailed(ctx, a.ID, "x"), store.ErrNotFound)
	if list, _ = st.ListPendingDrops(ctx); len(list) != 1 || list[0].ID != b.ID {
		t.Fatalf("after the drop: %+v", list)
	}
}
