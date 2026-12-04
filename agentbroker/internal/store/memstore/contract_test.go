package memstore_test

import (
	"testing"

	"github.com/morandeirachema/pamvmcp/internal/store"
	"github.com/morandeirachema/pamvmcp/internal/store/memstore"
	"github.com/morandeirachema/pamvmcp/internal/store/storetest"
)

func TestContract(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return memstore.New() })
}
