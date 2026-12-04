package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testDelegations covers the Phase 31 slice: the round trip, the token hash
// as the only way in (an empty hash is never a match), revocation as a
// one-time stamp, the sweep that deletes and returns exactly the expired rows,
// the computed status, and a parked call keeping its chain and owners.
func testDelegations(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	root := &store.Delegation{TokenHash: "h-root", Parent: "orch", Child: "worker", Tools: []string{"list_targets", "ssh_exec"},
		ActorChain: "orch>worker", RootOwner: "alice", CallID: "call-1", ExpiresAt: now.Add(time.Hour)}
	must(t, st.CreateDelegation(ctx, root))
	if root.ID == 0 || root.CreatedAt.IsZero() {
		t.Fatalf("id/created_at not assigned: %+v", root)
	}
	wantErr(t, st.CreateDelegation(ctx, &store.Delegation{TokenHash: "h-root", Parent: "x", Child: "y", ActorChain: "x>y", RootOwner: "a", ExpiresAt: now.Add(time.Hour)}), store.ErrConflict)
	nested := &store.Delegation{TokenHash: "h-nested", Parent: "worker", ParentDelegation: root.ID, Child: "helper", Tools: []string{"list_targets"},
		ActorChain: "orch>worker>helper", RootOwner: "alice", ExpiresAt: now.Add(30 * time.Minute)}
	must(t, st.CreateDelegation(ctx, nested))
	stale := &store.Delegation{TokenHash: "h-stale", Parent: "orch", Child: "other", ActorChain: "orch>other", RootOwner: "alice", ExpiresAt: now.Add(-time.Minute)}
	must(t, st.CreateDelegation(ctx, stale))

	got, err := st.GetDelegation(ctx, root.ID)
	must(t, err)
	if got.TokenHash != "h-root" || got.Parent != "orch" || got.Child != "worker" || len(got.Tools) != 2 || got.Tools[1] != "ssh_exec" ||
		got.ActorChain != "orch>worker" || got.RootOwner != "alice" || got.CallID != "call-1" || !got.ExpiresAt.Equal(now.Add(time.Hour)) || got.RevokedAt != nil || got.ParentDelegation != 0 {
		t.Fatalf("round trip: %+v", got)
	}
	got.Tools[0] = "mutated"
	again, _ := st.GetDelegation(ctx, root.ID)
	if again.Tools[0] != "list_targets" {
		t.Fatal("stored row mutated through the returned slice")
	}
	byHash, err := st.GetDelegationByTokenHash(ctx, "h-nested")
	must(t, err)
	if byHash.ID != nested.ID || byHash.ParentDelegation != root.ID || byHash.ActorChain != "orch>worker>helper" {
		t.Fatalf("by hash: %+v", byHash)
	}
	_, err = st.GetDelegationByTokenHash(ctx, "")
	wantErr(t, err, store.ErrNotFound)
	_, err = st.GetDelegationByTokenHash(ctx, "h-unknown")
	wantErr(t, err, store.ErrNotFound)
	_, err = st.GetDelegation(ctx, 999999)
	wantErr(t, err, store.ErrNotFound)

	if !root.Live(now) || stale.Live(now) || stale.Status(now) != store.DelegationExpired {
		t.Fatal("Live/Status")
	}
	must(t, st.RevokeDelegation(ctx, root.ID, "carol", now))
	wantErr(t, st.RevokeDelegation(ctx, root.ID, "dave", now), store.ErrConflict)
	wantErr(t, st.RevokeDelegation(ctx, 999999, "dave", now), store.ErrNotFound)
	got, _ = st.GetDelegation(ctx, root.ID)
	if got.RevokedAt == nil || !got.RevokedAt.Equal(now) || got.RevokedBy != "carol" || got.Status(now) != store.DelegationRevoked {
		t.Fatalf("revoke: %+v", got)
	}

	all, err := st.ListDelegations(ctx)
	must(t, err)
	if len(all) != 3 || all[0].ID != root.ID || all[1].ID != nested.ID || all[2].ID != stale.ID {
		t.Fatalf("list: %+v", all)
	}
	gone, err := st.SweepExpiredDelegations(ctx, now)
	must(t, err)
	if len(gone) != 1 || gone[0].ID != stale.ID || gone[0].Child != "other" {
		t.Fatalf("sweep: %+v", gone)
	}
	if gone, _ := st.SweepExpiredDelegations(ctx, now); len(gone) != 0 {
		t.Fatalf("second sweep took %+v", gone)
	}
	if all, _ := st.ListDelegations(ctx); len(all) != 2 {
		t.Fatalf("after sweep: %+v", all)
	}

	// A call parked by a delegated identity keeps its chain and every owner.
	p := &store.ParkedCall{CallID: "dc1", Agent: "worker", Owner: "alice", KeyID: 3, Subject: "delegation:1", Tool: "ssh_exec",
		Args: []byte(`{}`), Approvers: []string{"sre"}, RequestedAt: now, ExpiresAt: now.Add(time.Minute), ActorChain: "orch>worker", Owners: []string{"alice", "bob"}}
	must(t, st.CreateParkedCall(ctx, p))
	pc, err := st.GetParkedCall(ctx, "dc1")
	must(t, err)
	if pc.ActorChain != "orch>worker" || len(pc.Owners) != 2 || pc.Owners[1] != "bob" {
		t.Fatalf("parked chain: %+v", pc)
	}
	plain := &store.ParkedCall{CallID: "dc2", Agent: "bot", Owner: "alice", Tool: "x", Args: []byte(`{}`), Approvers: []string{}, RequestedAt: now, ExpiresAt: now.Add(time.Minute)}
	must(t, st.CreateParkedCall(ctx, plain))
	pc, _ = st.GetParkedCall(ctx, "dc2")
	if pc.ActorChain != "" || len(pc.Owners) != 0 {
		t.Fatalf("undelegated parked call grew a chain: %+v", pc)
	}
}
