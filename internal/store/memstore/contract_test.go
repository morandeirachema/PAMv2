package memstore

import (
	"testing"

	"github.com/morandeirachema/pamv2/internal/store/storetest"
)

// TestMemstoreContract runs the shared store conformance suite against memstore.
func TestMemstoreContract(t *testing.T) {
	storetest.RunStoreContract(t, New())
}

// TestMemstoreAuditChainContract runs the shared audit-chain conformance suite.
func TestMemstoreAuditChainContract(t *testing.T) {
	storetest.RunAuditChainContract(t, New())
}

// TestMemstoreCloseContract runs the shared Close conformance check.
func TestMemstoreCloseContract(t *testing.T) {
	storetest.RunCloseContract(t, New())
}

// TestMemstoreTrailContract runs the one trail's conformance suite (PAMv2's
// Phase 6) on a fresh store.
func TestMemstoreTrailContract(t *testing.T) {
	storetest.RunTrailContract(t, New())
}
