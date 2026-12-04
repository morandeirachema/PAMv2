package storetest

import (
	"context"
	"slices"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testHTTPTarget: an http target's allow list round-trips in order through
// every read path (Phase 33), a caller editing the slice it was handed cannot
// edit the stored row, and a target of another kind has none.
func testHTTPTarget(t *testing.T, st store.Store) {
	ctx := context.Background()
	allow := []string{"GET /v1/items/*", "POST /v1/items", "GET /v1/reports/**"}
	h := &store.Target{Name: "api-1", Kind: store.TargetKindHTTP, URL: "https://api.example.com/base", Allow: slices.Clone(allow)}
	must(t, st.CreateTarget(ctx, h))
	got, err := st.GetTarget(ctx, h.ID)
	must(t, err)
	if got.Kind != store.TargetKindHTTP || got.URL != "https://api.example.com/base" || !slices.Equal(got.Allow, allow) {
		t.Fatalf("get: %+v", got)
	}
	got.Allow[0] = "DELETE /**"
	byName, err := st.GetTargetByName(ctx, "api-1")
	must(t, err)
	if !slices.Equal(byName.Allow, allow) {
		t.Fatalf("stored allow list changed through a returned copy: %v", byName.Allow)
	}
	ssh := mkTarget(t, st, "plain")
	all, err := st.ListTargets(ctx)
	must(t, err)
	if len(all) != 2 || !slices.Equal(all[0].Allow, allow) || all[1].ID != ssh.ID || all[1].Allow != nil {
		t.Fatalf("list: %+v", all)
	}
	all[0].Allow[1] = "PUT /**"
	if again, _ := st.GetTarget(ctx, h.ID); !slices.Equal(again.Allow, allow) {
		t.Fatalf("stored allow list changed through a listed copy: %v", again.Allow)
	}
}
