package main

import (
	"context"
	"fmt"
	"testing"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestTheBootstrapKeyMeansOneThing is finding DM (PAMv2's Phase 14): under
// PAM_API_KEY_MODE=bootstrap, the default, the server's door accepts the
// bootstrap key until a person with the admin role exists and then refuses it,
// on record, as the agent broker's doors have since PAMvMCP Phase 29; an
// administrator past the first page of people counts. Under always it stays a
// permanent administrator. That both halves take one value of the setting is
// TestTheSharedSettingsMeanOneThing.
func TestTheBootstrapKeyMeansOneThing(t *testing.T) {
	ctx := context.Background()
	const key = "bootstrap-key-0123456789abcdef"
	resolve := func(st store.Store, gated bool) error {
		t.Helper()
		r, err := auth.NewResolver(st, key, "")
		if err != nil {
			t.Fatal(err)
		}
		if gated {
			r.BootstrapOnly(serverBootstrapGate(st))
		}
		_, err = r.Resolve(ctx, key)
		return err
	}
	st := memstore.New()
	if err := resolve(st, true); err != nil {
		t.Fatalf("no administrator yet: the key mints the first: %v", err)
	}
	// 600 people, the administrator last: past the gate's first page.
	for i := 0; i < 600; i++ {
		if err := st.CreateUser(ctx, &store.User{Username: fmt.Sprintf("person-%03d", i), Role: string(auth.RoleUser), TokenHash: fmt.Sprintf("h-%d", i), Active: true}); err != nil {
			t.Fatal(err)
		}
	}
	if err := resolve(st, true); err != nil {
		t.Fatalf("600 people, none of them an administrator: %v", err)
	}
	if err := st.CreateUser(ctx, &store.User{Username: "root-person", Role: string(auth.RoleAdmin), TokenHash: "h-admin", Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := resolve(st, true); err == nil {
		t.Fatal("an administrator exists and the bootstrap key still resolves at the server's door")
	}
	evs, err := st.ListAudit(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	refused := 0
	for _, ev := range evs {
		if ev.Action == "auth.bootstrap_refused" && ev.Actor == "bootstrap" && ev.Detail == bootstrapRefusedNote {
			refused++
		}
	}
	if refused != 1 {
		t.Fatalf("%d auth.bootstrap_refused rows, want 1", refused)
	}
	if err := resolve(st, false); err != nil {
		t.Fatalf("PAM_API_KEY_MODE=always: the key stays an administrator: %v", err)
	}
}
