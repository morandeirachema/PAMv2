package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/vault"
	"github.com/morandeirachema/pamv2/internal/vault/vaulttest"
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

// v1Database builds an in-memory store as the agent broker left it before
// PAMv2's Phase 2; see v1Rows.
func v1Database(t *testing.T, mk string) (st *memstore.Memstore, targetID, credID int64, hmacText, seedText string) {
	t.Helper()
	st = memstore.New()
	targetID, credID, hmacText, seedText = v1Rows(t, st, mk)
	return st, targetID, credID, hmacText, seedText
}

// v1Rows writes into an empty store what the agent broker left before PAMv2's
// Phase 2: every token v1:, sealed by its own vault under mk. A credential,
// both keys under custody, a stored outcome and a retained result; it returns
// the target and credential ids and the two custody texts.
func v1Rows(t *testing.T, st store.Store, mk string) (targetID, credID int64, hmacText, seedText string) {
	t.Helper()
	ctx := context.Background()
	seal := func(text, aad string) string {
		tok, err := vaulttest.SealV1(mk, text, aad)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	tg := &store.Target{Name: "web-01", Kind: "ssh", Host: "10.0.0.5"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	credID, _ = st.ReserveCredentialID(ctx)
	if err := st.CreateCredential(ctx, &store.Credential{ID: credID, TargetID: tg.ID, Username: "root", Kind: store.CredPassword, SecretEnc: seal("hunter2", store.CredentialAAD(tg.ID, credID))}); err != nil {
		t.Fatal(err)
	}
	hmacText, _ = auditchain.GenerateKeyText()
	seedText, _ = auditchain.GenerateSignSeedText()
	for name, text := range map[string]string{custodyHMACKey: hmacText, custodySignSeed: seedText} {
		if err := st.PutKeyMaterial(ctx, name, seal(text, store.KeyMaterialAAD(name))); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PutCallOutcome(ctx, "call-1", seal(`{"status":"executed"}`, store.CallOutcomeAAD("call-1")), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.PutCallResult(ctx, &store.CallResult{CallID: "call-2", SessionID: "sess-a", Agent: "bot", Tool: "ssh_exec", SHA256: "x", Bytes: 15, Sealed: seal(`{"output":"ok"}`, store.CallResultAAD("call-2", "sess-a")), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return tg.ID, credID, hmacText, seedText
}

// TestADatabaseFromBeforePhase2 is PAMv2's Phase 2 done-when at the store: a
// database the agent broker wrote with its own vault starts under the shared
// vault, which reads v1:; -rewrap converts every token in one walk, under the
// same key; a vault that reads only v2: then opens all of it, custody included;
// and a second run keeps everything. (That a credential from such a database
// serves a tool call is api.TestACredentialSealedBeforePhase2ServesACall.)
func TestADatabaseFromBeforePhase2(t *testing.T) {
	mk, _ := vault.GenerateMasterKey()
	databaseFromBeforePhase2(t, memstore.New(), mk)
}

// TestADatabaseFromBeforePhase2Postgres is the same on PostgreSQL, where the
// conversion is one transaction. CI's broker-pgstore job provides the
// database; without PAM_TEST_DATABASE_URL it is skipped.
func TestADatabaseFromBeforePhase2Postgres(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	mk, _ := vault.GenerateMasterKey()
	databaseFromBeforePhase2(t, st, mk)
}

// databaseFromBeforePhase2 fills the empty st as v1Rows does and proves the
// three things Phase 2 is done on: it starts, its credential still opens (a
// tool call made with one is the api package's test), and it re-wraps.
func databaseFromBeforePhase2(t *testing.T, st store.Store, mk string) {
	t.Helper()
	ctx := context.Background()
	plain, _ := vault.New(mk) // reads v2: only
	v, err := plain.ReadsV1(mk)
	if err != nil {
		t.Fatal(err)
	}
	targetID, credID, hmacText, seedText := v1Rows(t, st, mk)
	wantKey, _ := auditchain.ParseKeyText(hmacText)
	wantSign, _ := auditchain.ParseSignSeedText(seedText)

	// It starts: every token opens, and custody hands back the keys it holds.
	if err := startupVaultCheck(ctx, st, v); err != nil {
		t.Fatalf("a database from before Phase 2 must start: %v", err)
	}
	if key, sign, err := loadChainKeys(ctx, st, v, ""); err != nil || !bytes.Equal(key, wantKey) || !sign.Equal(wantSign) {
		t.Fatalf("custody of v1: keys: %v", err)
	}
	// A vault that reads only v2: would not have started.
	if bad, _ := checkVault(ctx, st, plain); bad != 5 {
		t.Fatalf("tokens a v2:-only vault cannot open: %d, want 5", bad)
	}

	// -rewrap converts all five in one walk, under the same key.
	res, err := rewrap(ctx, st, v, v)
	if err != nil || res != (rewrapResult{Converted: 5}) {
		t.Fatalf("conversion: %+v %v", res, err)
	}
	if err := st.VaultTokens(ctx, func(it store.RewrapItem) error {
		if !vault.IsCurrent(it.Token) {
			t.Errorf("%s is still not v2:", rewrapLabel(it))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := startupVaultCheck(ctx, st, plain); err != nil {
		t.Fatalf("after the conversion a v2:-only vault starts: %v", err)
	}
	if key, sign, err := loadChainKeys(ctx, st, plain, ""); err != nil || !bytes.Equal(key, wantKey) || !sign.Equal(wantSign) {
		t.Fatalf("custody after the conversion: %v", err)
	}
	c, _ := st.GetCredential(ctx, credID)
	if got, err := plain.Decrypt(ctx, c.SecretEnc, store.CredentialAAD(targetID, credID)); err != nil || got != "hunter2" {
		t.Fatalf("the converted credential: %q %v", got, err)
	}

	// A second run keeps everything.
	if res, err := rewrap(ctx, st, v, v); err != nil || res != (rewrapResult{Kept: 5}) {
		t.Fatalf("second run: %+v %v", res, err)
	}
}

// TestRewrapRotatesFromV1 moves a database from before Phase 2 straight to a
// new KEK in one run: its v1: tokens are converted under the new KEK, a v2: one
// sealed since is moved, and only the new KEK opens them afterwards.
func TestRewrapRotatesFromV1(t *testing.T) {
	ctx := context.Background()
	mk, _ := vault.GenerateMasterKey()
	cur, _ := vault.New(mk)
	cur, _ = cur.ReadsV1(mk)
	st, _, _, _, _ := v1Database(t, mk)
	since, _ := cur.Encrypt(ctx, "seed", store.KeyMaterialAAD("since"))
	if err := st.PutKeyMaterial(ctx, "since", since); err != nil {
		t.Fatal(err)
	}
	mk2, _ := vault.GenerateMasterKey()
	next, _ := vault.New(mk2)
	res, err := rewrap(ctx, st, next, cur)
	if err != nil || res != (rewrapResult{Converted: 5, Rewrapped: 1}) {
		t.Fatalf("rotation: %+v %v", res, err)
	}
	if err := startupVaultCheck(ctx, st, next); err != nil {
		t.Fatalf("the new KEK opens everything: %v", err)
	}
	if bad, _ := checkVault(ctx, st, cur); bad != 6 {
		t.Fatalf("tokens the retired KEK still opens: %d of 6", 6-bad)
	}
}

// TestRewrapRefusesTheOldVariable: PAM_MASTER_KEY_OLD meant "the key the tokens
// are sealed under" until PAMv2's Phase 2; -rewrap now reads the KEK in use and
// PAM_NEW_KEK_*, as pam-server -rotate-kek does, so a run with the old
// variable set refuses before it opens anything, rather than guessing.
func TestRewrapRefusesTheOldVariable(t *testing.T) {
	t.Setenv("PAM_MASTER_KEY_OLD", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err := runRewrap(); err == nil || !strings.Contains(err.Error(), "PAM_NEW_KEK") {
		t.Fatalf("PAM_MASTER_KEY_OLD must be refused, naming what replaced it: %v", err)
	}
}
