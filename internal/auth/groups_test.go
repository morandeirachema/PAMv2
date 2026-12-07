package auth

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestPrincipalCarriesGroupsAndTheBootstrapMark proves what the agent broker
// reads off a principal of this resolver since PAMv2's Phase 4: a person's
// groups from their row, by their token and by their session alike, and the
// mark of a bootstrap key, which has no row. Nil principals hold nothing.
func TestPrincipalCarriesGroupsAndTheBootstrapMark(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	if err := st.CreateUser(ctx, &store.User{Username: "ana", Role: "approver", Groups: []string{"sre", "dba"}, TokenHash: TokenHash("ana-token")}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, &store.Session{Username: "ana", Role: "approver", TokenHash: TokenHash("ana-session"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r, err := NewResolver(st, "bootstrap-key-0123456789", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ana-token", "ana-session"} {
		p, err := r.Resolve(ctx, key)
		if err != nil || !slices.Equal(p.Groups, []string{"sre", "dba"}) || p.Bootstrap {
			t.Fatalf("%s: %+v %v", key, p, err)
		}
	}
	p, err := r.Resolve(ctx, "bootstrap-key-0123456789")
	if err != nil || !p.Bootstrap || !p.IsAdmin() {
		t.Fatalf("bootstrap key: %+v %v", p, err)
	}
	var none *Principal
	if none.Can(CapReadInventory) || none.IsAdmin() {
		t.Fatal("a nil principal must hold nothing")
	}
}
