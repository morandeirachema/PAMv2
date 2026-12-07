package inventory_test

import (
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/inventory"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/agents/store/storetest"
	servermem "github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestTheAgentBrokersContractOverTheServersInventory runs the agent broker's
// whole store contract against its store with the inventory in the server's
// (PAMv2's Phase 5): what the agent broker does with its targets,
// credentials and grants holds when they are the server's rows.
func TestTheAgentBrokersContractOverTheServersInventory(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return inventory.Over(memstore.New(), servermem.New()) })
}
