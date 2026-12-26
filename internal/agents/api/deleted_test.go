package api_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

// TestWhatIsDeletedHereComesBackThere is PAMv2's Phase 37 in the agent
// broker: what its administrators delete is kept by the server's store, under
// their name, and restored there; no grant comes back with it, so to an agent
// a restored target is still one it was never granted.
func TestWhatIsDeletedHereComesBackThere(t *testing.T) {
	door := &fakeDoor{reaches: []string{"web-01"}, admits: map[string][]int64{}}
	h, srv := newOneInventoryHarness(t, doorPolicy, door, func(o *api.Options) { o.DeletedKeepDays = 30 })
	ctx := context.Background()
	web, err := srv.GetTargetByName(ctx, "web-01")
	if err != nil {
		t.Fatal(err)
	}
	var c store.Credential
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", web.ID), adminKey, map[string]any{"username": "kept", "kind": store.CredPassword, "secret": "pw"}, &c), 201)
	sealed, err := srv.GetCredential(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	h.want(h.do("DELETE", fmt.Sprintf("/api/credentials/%d", c.ID), adminKey, nil, nil), 204)
	h.want(h.do("DELETE", fmt.Sprintf("/api/targets/%d", web.ID), adminKey, nil, nil), 204)
	items, err := srv.ListDeleted(ctx)
	if err != nil || len(items) != 2 || items[0].Kind != serverstore.DeletedTarget || items[1].RefID != c.ID || items[0].DeletedBy == "" || items[1].DeletedBy != items[0].DeletedBy {
		t.Fatalf("kept by the server's store: %+v %v", items, err)
	}
	if d := time.Until(items[0].KeepUntil); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("kept for %s, want 30 days", d)
	}
	for _, it := range items { // the target first, then what was deleted before it
		if _, err := srv.RestoreDeleted(ctx, it.ID, serverstore.RestoreOptions{At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	if back, err := srv.GetCredential(ctx, c.ID); err != nil || back.SecretEnc != sealed.SecretEnc {
		t.Fatalf("the credential restored: %+v %v", back, err)
	}
	if gs, err := srv.ListAgentGrants(ctx, web.ID); err != nil || len(gs) != 0 {
		t.Fatalf("an agent's grant came back: %+v %v", gs, err)
	}
	h.want(h.do("GET", fmt.Sprintf("/api/targets/%d/credentials", web.ID), adminKey, nil, nil), 200)
}
