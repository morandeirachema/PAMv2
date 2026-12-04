package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testGrantLifecycle covers the Phase 23 slice: the expiry, issuer and
// justification round-trip, Live as the one rule, use stamps, the sweep that
// deletes and returns exactly the expired rows, and the per-pair release.
func testGrantLifecycle(t *testing.T, st store.Store) {
	ctx := context.Background()
	t1, t2 := mkTarget(t, st, "jit1"), mkTarget(t, st, "jit2")
	must(t, st.CreateAgentKey(ctx, &store.AgentKey{Name: "bot", Owner: "a", TokenHash: "h"}))
	now := time.Now().UTC().Truncate(time.Microsecond)
	soon := now.Add(time.Hour)
	past := now.Add(-time.Minute)
	jit := &store.TargetGrant{TargetID: t1.ID, Agent: "bot", ExpiresAt: &soon, GrantedBy: "policy:staging-jit", Justification: "deploy 42"}
	must(t, st.CreateGrant(ctx, jit))
	standing := &store.TargetGrant{TargetID: t2.ID, Agent: "bot", GrantedBy: "admin"}
	must(t, st.CreateGrant(ctx, standing))
	stale := &store.TargetGrant{TargetID: t2.ID, Agent: "other", ExpiresAt: &past, GrantedBy: "carol"}
	must(t, st.CreateGrant(ctx, stale))

	got, _ := st.ListGrants(ctx, t1.ID)
	if len(got) != 1 || got[0].ExpiresAt == nil || !got[0].ExpiresAt.Equal(soon) || got[0].GrantedBy != "policy:staging-jit" || got[0].Justification != "deploy 42" || got[0].LastUsedAt != nil {
		t.Fatalf("jit grant not persisted: %+v", got)
	}
	if !got[0].Live(now) || got[0].Live(soon) || !standing.Live(now.Add(100*365*24*time.Hour)) || stale.Live(now) {
		t.Fatal("Live")
	}
	// Mutating the returned row must not touch the stored one.
	*got[0].ExpiresAt = time.Time{}
	again, _ := st.ListGrants(ctx, t1.ID)
	if again[0].ExpiresAt.IsZero() {
		t.Fatal("stored row mutated through the returned pointer")
	}

	must(t, st.TouchGrant(ctx, jit.ID, now))
	got, _ = st.ListGrants(ctx, t1.ID)
	if got[0].LastUsedAt == nil || !got[0].LastUsedAt.Equal(now) {
		t.Fatalf("touch: %+v", got[0].LastUsedAt)
	}
	wantErr(t, st.TouchGrant(ctx, 9999, now), store.ErrNotFound)

	// The sweep takes exactly the expired rows and reports them.
	gone, err := st.SweepExpiredGrants(ctx, now)
	must(t, err)
	if len(gone) != 1 || gone[0].ID != stale.ID || gone[0].Agent != "other" || gone[0].GrantedBy != "carol" {
		t.Fatalf("sweep: %+v", gone)
	}
	all, _ := st.ListGrants(ctx, 0)
	if len(all) != 2 {
		t.Fatalf("after sweep: %+v", all)
	}
	gone, err = st.SweepExpiredGrants(ctx, now)
	must(t, err)
	if len(gone) != 0 {
		t.Fatal("second sweep found rows")
	}
	// At the expiry itself the grant is gone.
	gone, _ = st.SweepExpiredGrants(ctx, soon)
	if len(gone) != 1 || gone[0].ID != jit.ID {
		t.Fatalf("sweep at expiry: %+v", gone)
	}

	// Release by (target, agent).
	must(t, st.DeleteGrantFor(ctx, t2.ID, "bot"))
	wantErr(t, st.DeleteGrantFor(ctx, t2.ID, "bot"), store.ErrNotFound)
	all, _ = st.ListGrants(ctx, 0)
	if len(all) != 0 {
		t.Fatalf("release: %+v", all)
	}
}
