package inventory_test

import (
	"context"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/inventory"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/agents/store/storetest"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	servermem "github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestTheAgentBrokersContractOverTheServersInventory runs the agent broker's
// whole store contract against its store with the inventory in the server's
// (PAMv2's Phase 5): what the agent broker does with its targets,
// credentials and grants holds when they are the server's rows.
func TestTheAgentBrokersContractOverTheServersInventory(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return inventory.Over(memstore.New(), servermem.New()) })
}

// TestNoToolOpensATunnel (PAMv2's Phase 21): a tcp target is reached by a
// person's forwarded port, a byte stream no tool can bound or redact; the
// agent broker's inventory never holds one, so no grant, no tool and no
// listing reaches it.
func TestNoToolOpensATunnel(t *testing.T) {
	ctx := context.Background()
	srv := servermem.New()
	if err := srv.CreateTarget(ctx, &serverstore.Target{Name: "plc-1", Host: "10.0.0.7", Port: 502, OSType: "linux", Protocol: "tcp"}); err != nil {
		t.Fatal(err)
	}
	inv := inventory.Over(memstore.New(), srv)
	if _, err := inv.GetTargetByName(ctx, "plc-1"); err != store.ErrNotFound {
		t.Fatalf("the agents' inventory holds a tcp target: %v", err)
	}
	if all, err := inv.ListTargets(ctx); err != nil || len(all) != 0 {
		t.Fatalf("the agents' inventory lists %v (%v)", all, err)
	}
}
