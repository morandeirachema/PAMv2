package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

// TestRewrap: every vault token (credentials, custody rows, a stored outcome,
// a retained result) sealed under key A opens only under key B after a re-wrap
// to B; a second run is a no-op; a token sealed under a third key aborts the
// run with nothing changed; the start-up check refuses a store holding such a
// token.
func TestRewrap(t *testing.T) {
	ctx := context.Background()
	newVault := func() *vault.Vault {
		mk, _ := vault.GenerateMasterKey()
		v, _ := vault.New(mk)
		return v
	}
	vA, vB, vC := newVault(), newVault(), newVault()
	st := memstore.New()

	// Two credentials, the custody rows and one outcome, all under A.
	tg := &store.Target{Name: "web-01", Kind: "ssh", Host: "10.0.0.5"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	var credIDs []int64
	for _, secret := range []string{"hunter2", "s3cret"} {
		id, _ := st.ReserveCredentialID(ctx)
		sealed, err := vA.Encrypt(ctx, secret, store.CredentialAAD(tg.ID, id))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.CreateCredential(ctx, &store.Credential{ID: id, TargetID: tg.ID, Username: "root", Kind: store.CredPassword, SecretEnc: sealed}); err != nil {
			t.Fatal(err)
		}
		credIDs = append(credIDs, id)
	}
	if _, _, err := loadChainKeys(ctx, st, vA, ""); err != nil {
		t.Fatal(err)
	}
	outcome, _ := vA.Encrypt(ctx, `{"status":"executed"}`, store.CallOutcomeAAD("call-1"))
	if err := st.PutCallOutcome(ctx, "call-1", outcome, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// A retained result (Phase 32), sealed under its call AND its run.
	retained, _ := vA.Encrypt(ctx, `{"output":"ok"}`, store.CallResultAAD("call-2", "sess-a"))
	if err := st.PutCallResult(ctx, &store.CallResult{CallID: "call-2", SessionID: "sess-a", Agent: "bot", Tool: "ssh_exec", SHA256: "x", Bytes: 15, Sealed: retained, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	// Before: B opens nothing, and a server configured with B would refuse to start.
	if bad, _ := checkVault(ctx, st, vB); bad != 6 {
		t.Fatalf("tokens not opening under B before re-wrap: %d, want 6", bad)
	}
	if err := startupVaultCheck(ctx, st, vB); err == nil || !strings.Contains(err.Error(), "-rewrap") {
		t.Fatalf("start-up check must refuse and name the fix: %v", err)
	}

	res, err := rewrap(ctx, st, vB, vA)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rewrapped != 6 || res.Kept != 0 {
		t.Fatalf("first run: %+v", res)
	}
	// Everything opens under B and nothing under A.
	for _, id := range credIDs {
		c, _ := st.GetCredential(ctx, id)
		if _, err := vB.Decrypt(ctx, c.SecretEnc, store.CredentialAAD(tg.ID, id)); err != nil {
			t.Fatalf("credential %d does not open under B", id)
		}
		if _, err := vA.Decrypt(ctx, c.SecretEnc, store.CredentialAAD(tg.ID, id)); err == nil {
			t.Fatalf("credential %d still opens under A", id)
		}
	}
	if _, _, err := loadChainKeys(ctx, st, vB, ""); err != nil {
		t.Fatalf("custody does not open under B: %v", err)
	}
	if _, _, err := loadChainKeys(ctx, st, vA, ""); err == nil {
		t.Fatal("custody still opens under A")
	}
	sealed, _ := st.GetCallOutcome(ctx, "call-1")
	if _, err := vB.Decrypt(ctx, sealed, store.CallOutcomeAAD("call-1")); err != nil {
		t.Fatal("outcome does not open under B")
	}
	if r, _ := st.GetCallResult(ctx, "call-2"); r == nil {
		t.Fatal("retained result gone")
	} else if plain, err := vB.Decrypt(ctx, r.Sealed, store.CallResultAAD("call-2", "sess-a")); err != nil || plain != `{"output":"ok"}` {
		t.Fatalf("retained result does not open under B: %q %v", plain, err)
	}
	if err := startupVaultCheck(ctx, st, vB); err != nil {
		t.Fatalf("start-up check under B: %v", err)
	}

	// A second run converges: nothing to do.
	res, err = rewrap(ctx, st, vB, vA)
	if err != nil || res.Rewrapped != 0 || res.Kept != 6 {
		t.Fatalf("second run: %+v %v", res, err)
	}

	// A token sealed under a third key aborts the run, and nothing changes.
	stray, _ := vC.Encrypt(ctx, "seed", store.KeyMaterialAAD("stray"))
	if err := st.PutKeyMaterial(ctx, "stray", stray); err != nil {
		t.Fatal(err)
	}
	before, _ := st.GetCredential(ctx, credIDs[0])
	vD := newVault()
	if _, err := rewrap(ctx, st, vD, vB); err == nil || !strings.Contains(err.Error(), "neither") {
		t.Fatalf("a stray token must abort: %v", err)
	}
	after, _ := st.GetCredential(ctx, credIDs[0])
	if after.SecretEnc != before.SecretEnc {
		t.Fatal("an aborted run changed a token")
	}
	if v, _ := st.GetKeyMaterial(ctx, "stray"); v != stray {
		t.Fatal("an aborted run changed the stray token")
	}
	if err := startupVaultCheck(ctx, st, vB); err == nil || !strings.Contains(err.Error(), "1 tokens") {
		t.Fatalf("start-up check must count the stray token: %v", err)
	}
}
