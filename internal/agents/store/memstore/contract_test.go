package memstore_test

import (
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/agents/store/storetest"
)

func TestContract(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return memstore.New() })
}
