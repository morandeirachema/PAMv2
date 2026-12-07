package pgstore_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/maint"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// TestKeyMaterialIsShared is PAMv2's Phase 3, step 3: the agent broker's key
// material lives in the table the server keeps. A database the agent broker
// wrote before has its keys moved there on the first start. In a database both
// programs use, each program's keys sit beside the other's under one KEK and
// the same AAD, so the server's KEK rotation (-rotate-kek, maint.RotateVaultKEK)
// re-seals the agent broker's keys too, and the agent broker's own walk sees
// both programs' keys open under the new KEK.
func TestKeyMaterialIsShared(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	aad := store.KeyMaterialAAD("audit_hmac_key")
	if aad != serverstore.KeyMaterialAAD("audit_hmac_key") {
		t.Fatalf("the two programs build the key material AAD differently: %q", aad)
	}

	// The agent broker's database as it was: its key in its own table.
	old, err := pgstore.OpenLegacy(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := v.Encrypt(ctx, "an hmac key under custody", aad)
	if err := old.PutKeyMaterial(ctx, "audit_hmac_key", sealed); err != nil {
		t.Fatal(err)
	}
	old.Close()

	broker, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the first start: %v", err)
	}
	defer broker.Close()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var inPublic, ownTableLeft bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.key_material WHERE name = 'audit_hmac_key'), to_regclass('broker.key_material') IS NOT NULL`).Scan(&inPublic, &ownTableLeft); err != nil {
		t.Fatal(err)
	}
	if !inPublic || ownTableLeft {
		t.Fatalf("the key is in the shared table: %v; the agent broker's own table is left: %v", inPublic, ownTableLeft)
	}
	if got, err := broker.GetKeyMaterial(ctx, "audit_hmac_key"); err != nil || got != sealed {
		t.Fatalf("the agent broker reads its key: %v", err)
	}
	if err := broker.PutKeyMaterial(ctx, "audit_hmac_key", "v2:other"); err == nil {
		t.Fatal("a second writer of the same name must conflict, as before")
	}

	// The server, in the same database and under the same KEK, keeps its key beside it.
	server, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	serverSealed, _ := v.Encrypt(ctx, "the server's live-bus key", serverstore.KeyMaterialAAD("live_bus_key"))
	if _, err := server.EnsureKeyMaterial(ctx, "live_bus_key", serverSealed); err != nil {
		t.Fatal(err)
	}

	// The server's KEK rotation covers the agent broker's key too.
	mk2, _ := vault.GenerateMasterKey()
	v2, _ := vault.New(mk2)
	if n, err := maint.RotateVaultKEK(ctx, server, v, v2); err != nil || n < 2 {
		t.Fatalf("the server's rotation: %d secrets, %v", n, err)
	}
	got, _ := broker.GetKeyMaterial(ctx, "audit_hmac_key")
	if plain, err := v2.Decrypt(ctx, got, aad); err != nil || plain != "an hmac key under custody" {
		t.Fatalf("the agent broker's key under the new KEK: %q %v", plain, err)
	}
	if _, err := v.Decrypt(ctx, got, aad); err == nil {
		t.Fatal("the agent broker's key still opens under the retired KEK")
	}

	// The agent broker's own walk sees both programs' keys, all under the new KEK.
	keys := 0
	if err := broker.VaultTokens(ctx, func(it store.RewrapItem) error {
		if it.Kind != store.RewrapKeyMaterial {
			return nil
		}
		keys++
		if _, err := v2.Decrypt(ctx, it.Token, store.KeyMaterialAAD(it.Name)); err != nil {
			t.Errorf("%s does not open under the new KEK", it.Name)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if keys != 2 {
		t.Fatalf("the agent broker's walk saw %d keys, want both programs' 2", keys)
	}
}
