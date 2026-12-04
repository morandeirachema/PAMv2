package storetest

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testK8sTarget: a k8s target's CA round-trips through every read path, and a
// grant's namespaces round-trip in order through the listing and the expiry
// sweep (Phase 40); a caller editing the slice it was handed cannot edit the
// stored row, and a grant on another kind has none.
func testK8sTarget(t *testing.T, st store.Store) {
	ctx := context.Background()
	const ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	k := &store.Target{Name: "prod-cluster", Kind: store.TargetKindK8s, URL: "https://10.0.0.1:6443", CA: ca}
	must(t, st.CreateTarget(ctx, k))
	got, err := st.GetTarget(ctx, k.ID)
	must(t, err)
	if got.Kind != store.TargetKindK8s || got.URL != "https://10.0.0.1:6443" || got.CA != ca || got.Allow != nil {
		t.Fatalf("get: %+v", got)
	}
	if byName, err := st.GetTargetByName(ctx, "prod-cluster"); err != nil || byName.CA != ca {
		t.Fatalf("by name: %+v %v", byName, err)
	}
	ssh := mkTarget(t, st, "plain-k")
	all, err := st.ListTargets(ctx)
	must(t, err)
	if len(all) != 2 || all[0].CA != ca || all[1].ID != ssh.ID || all[1].CA != "" {
		t.Fatalf("list: %+v", all)
	}

	ns := []string{"payments", "web"}
	g := &store.TargetGrant{TargetID: k.ID, Agent: "bot", Namespaces: slices.Clone(ns)}
	must(t, st.CreateGrant(ctx, g))
	must(t, st.CreateGrant(ctx, &store.TargetGrant{TargetID: ssh.ID, Agent: "bot"}))
	grants, err := st.ListGrants(ctx, 0)
	must(t, err)
	if len(grants) != 2 || !slices.Equal(grants[0].Namespaces, ns) || grants[1].Namespaces != nil {
		t.Fatalf("grants: %+v", grants)
	}
	if !grants[0].Covers("payments") || grants[0].Covers("kube-system") || grants[0].Covers("") || grants[1].Covers("payments") {
		t.Fatalf("covers: %+v", grants)
	}
	grants[0].Namespaces[0] = "kube-system"
	if again, _ := st.ListGrants(ctx, k.ID); len(again) != 1 || !slices.Equal(again[0].Namespaces, ns) {
		t.Fatalf("stored namespaces changed through a returned copy: %+v", again)
	}

	// A time-bound grant's namespaces come back with the sweep that deletes it.
	exp := time.Now().Add(-time.Minute)
	jit := &store.TargetGrant{TargetID: k.ID, Agent: "jit-bot", ExpiresAt: &exp, Namespaces: []string{"batch"}}
	must(t, st.CreateGrant(ctx, jit))
	gone, err := st.SweepExpiredGrants(ctx, time.Now())
	must(t, err)
	if len(gone) != 1 || gone[0].ID != jit.ID || !slices.Equal(gone[0].Namespaces, []string{"batch"}) {
		t.Fatalf("swept: %+v", gone)
	}
}
