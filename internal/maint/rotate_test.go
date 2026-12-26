package maint

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// newVault builds a vault with a fresh random master key for the test.
func newVault(t *testing.T) *vault.Vault {
	t.Helper()
	key, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestRotateVaultKEKSettings proves the KEK rotation also re-wraps vault-encrypted
// config settings (Phase 12) — without this the server can't decrypt them after
// the master key changes.
func TestRotateVaultKEKSettings(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)

	secEnc, _ := from.Encrypt(ctx, "bind-pw", store.ConfigAAD("PAM_LDAP_BIND_PASSWORD"))
	if err := st.PutSetting(ctx, &store.Setting{Key: "PAM_LDAP_BIND_PASSWORD", Value: secEnc, Secret: true}); err != nil {
		t.Fatal(err)
	}
	// A non-secret setting must be left untouched (not double-processed).
	if err := st.PutSetting(ctx, &store.Setting{Key: "PAM_LDAP_URL", Value: "ldaps://dc", Secret: false}); err != nil {
		t.Fatal(err)
	}

	n, err := RotateVaultKEK(ctx, st, from, to)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if n != 1 {
		t.Fatalf("rotated %d, want 1 (the secret setting)", n)
	}
	got, _ := st.GetSetting(ctx, "PAM_LDAP_BIND_PASSWORD")
	if pt, err := to.Decrypt(ctx, got.Value, store.ConfigAAD("PAM_LDAP_BIND_PASSWORD")); err != nil || pt != "bind-pw" {
		t.Fatalf("secret setting not re-wrapped under new KEK: pt=%q err=%v", pt, err)
	}
	if plain, _ := st.GetSetting(ctx, "PAM_LDAP_URL"); plain.Value != "ldaps://dc" {
		t.Fatalf("non-secret setting was altered: %q", plain.Value)
	}
}

// TestRotateVaultKEK checks re-encryption moves every secret from the old vault
// to the new one, preserving plaintext, AAD binding, and the confirmed flag.
func TestRotateVaultKEK(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)

	// Seed a credential and an MFA enrollment encrypted under `from`.
	target := &store.Target{Name: "web", Host: "h", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	cred := &store.Credential{TargetID: target.ID, Username: "root", SecretType: "password"}
	if err := st.CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	credEnc, _ := from.Encrypt(ctx, "cred-secret", store.CredentialAAD(target.ID, cred.ID))
	if err := st.UpdateCredentialSecretEnc(ctx, cred.ID, credEnc); err != nil {
		t.Fatal(err)
	}
	// An OAuth login nobody completed holds no secret yet (the agent broker's,
	// since PAMv2's Phase 5): the rotation passes over it.
	pending := &store.Credential{TargetID: target.ID, Username: "svc", SecretType: "oauth_login", ForUser: "carol"}
	if err := st.CreateCredential(ctx, pending); err != nil {
		t.Fatal(err)
	}
	mfaEnc, _ := from.Encrypt(ctx, "TOTPSECRET", store.MFAAAD("alice"))
	if err := st.UpsertMFAEnrollment(ctx, &store.MFAEnrollment{Username: "alice", SecretEnc: mfaEnc, Confirmed: true}); err != nil {
		t.Fatal(err)
	}

	n, err := RotateVaultKEK(ctx, st, from, to)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if n != 2 {
		t.Fatalf("rotated %d secrets, want 2", n)
	}

	// The secrets now decrypt with the new vault, not the old one.
	got, _ := st.GetCredential(ctx, cred.ID)
	if pt, err := to.Decrypt(ctx, got.SecretEnc, store.CredentialAAD(target.ID, cred.ID)); err != nil || pt != "cred-secret" {
		t.Fatalf("new vault should decrypt credential: %q %v", pt, err)
	}
	if _, err := from.Decrypt(ctx, got.SecretEnc, store.CredentialAAD(target.ID, cred.ID)); err == nil {
		t.Fatal("old vault must no longer decrypt the rotated credential")
	}

	enr, _ := st.GetMFAEnrollment(ctx, "alice")
	if !enr.Confirmed {
		t.Fatal("rotation must preserve the confirmed flag")
	}
	if pt, err := to.Decrypt(ctx, enr.SecretEnc, store.MFAAAD("alice")); err != nil || pt != "TOTPSECRET" {
		t.Fatalf("new vault should decrypt MFA secret: %q %v", pt, err)
	}

	// Idempotent/resumable: re-running against the same store must not fail on the
	// already-rotated rows (it would strand a partially-rotated store otherwise).
	n2, err := RotateVaultKEK(ctx, st, from, to)
	if err != nil {
		t.Fatalf("re-run after full rotation should be a no-op, got: %v", err)
	}
	if n2 != 0 {
		t.Fatalf("re-run rotated %d secrets, want 0 (all already rotated)", n2)
	}
}

// TestCredentialAADBindsToCredential proves a vaulted secret is bound to its
// specific credential row: a ciphertext for one credential cannot be decrypted
// as another credential, even on the same target.
func TestCredentialAADBindsToCredential(t *testing.T) {
	ctx := context.Background()
	v := newVault(t)
	const targetID = int64(7)
	encA, err := v.Encrypt(ctx, "secret-A", store.CredentialAAD(targetID, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Decrypt(ctx, encA, store.CredentialAAD(targetID, 2)); err == nil {
		t.Fatal("ciphertext for cred 1 must not decrypt as cred 2 on the same target")
	}
	if pt, err := v.Decrypt(ctx, encA, store.CredentialAAD(targetID, 1)); err != nil || pt != "secret-A" {
		t.Fatalf("correct AAD should decrypt: %q %v", pt, err)
	}
}

// TestRotateVaultKEKResumesPartial proves a rotation interrupted partway can be
// resumed: rows already under the new KEK are skipped, and the remaining ones
// are rotated, without either KEK having to decrypt the whole store.
func TestRotateVaultKEKResumesPartial(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)
	target := &store.Target{Name: "web", Host: "h", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	// Two credentials: one already under the NEW KEK (as if a prior run rotated it
	// before crashing), one still under the OLD KEK.
	credA := &store.Credential{TargetID: target.ID, Username: "a", SecretType: "password"}
	if err := st.CreateCredential(ctx, credA); err != nil {
		t.Fatal(err)
	}
	rotatedEnc, _ := to.Encrypt(ctx, "already", store.CredentialAAD(target.ID, credA.ID))
	if err := st.UpdateCredentialSecretEnc(ctx, credA.ID, rotatedEnc); err != nil {
		t.Fatal(err)
	}
	credB := &store.Credential{TargetID: target.ID, Username: "b", SecretType: "password"}
	if err := st.CreateCredential(ctx, credB); err != nil {
		t.Fatal(err)
	}
	pendingEnc, _ := from.Encrypt(ctx, "pending", store.CredentialAAD(target.ID, credB.ID))
	if err := st.UpdateCredentialSecretEnc(ctx, credB.ID, pendingEnc); err != nil {
		t.Fatal(err)
	}

	n, err := RotateVaultKEK(ctx, st, from, to)
	if err != nil {
		t.Fatalf("resume should not fail on the already-rotated row: %v", err)
	}
	if n != 1 {
		t.Fatalf("rotated %d, want 1 (only the pending row)", n)
	}
	creds, _ := st.ListCredentials(ctx, target.ID, 0, 0)
	for _, c := range creds {
		if _, err := to.Decrypt(ctx, c.SecretEnc, store.CredentialAAD(target.ID, c.ID)); err != nil {
			t.Fatalf("credential %q should decrypt under the new KEK after resume: %v", c.Username, err)
		}
	}
}

// TestRotateVaultKEKKeyMaterial proves shared key custody (Phase 42) is
// re-wrapped by a KEK rotation.
//
// Why it earns its own test: the SSH proxy host key and the Zero Standing
// Privilege CA key are the only vaulted secrets NOT reached through a
// credential, an MFA enrollment or a setting, and leaving them out was a real
// outage rather than a cosmetic omission. `-rotate-kek` reported success, and
// the next startup read back an envelope still sealed under the OLD key, failed
// to unwrap it, and refused to boot — correctly, because silently regenerating
// a host key or a CA is exactly the MITM-shaped event Phase 42 exists to
// prevent. This test fails if that path is ever dropped again.
func TestRotateVaultKEKKeyMaterial(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)

	const hostPEM, caPEM = "-----BEGIN OPENSSH PRIVATE KEY----- host", "-----BEGIN OPENSSH PRIVATE KEY----- ca"
	for name, pem := range map[string]string{"ssh_host_key": hostPEM, "ssh_ca_key": caPEM} {
		enc, err := from.Encrypt(ctx, pem, store.KeyMaterialAAD(name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.EnsureKeyMaterial(ctx, name, enc); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := RotateVaultKEK(ctx, st, from, to); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	keys, err := st.ListKeyMaterial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 {
		t.Fatalf("got %d keys, want 2", len(keys))
	}
	want := map[string]string{"ssh_ca_key": caPEM, "ssh_host_key": hostPEM}
	for _, k := range keys {
		// The new KEK must unwrap it — this is what startup will do.
		got, err := to.Decrypt(ctx, k.Value, store.KeyMaterialAAD(k.Name))
		if err != nil {
			t.Fatalf("key %q does not decrypt under the new KEK (the server would refuse to boot): %v", k.Name, err)
		}
		if got != want[k.Name] {
			t.Fatalf("key %q round-tripped to %q, want %q", k.Name, got, want[k.Name])
		}
		// And the old KEK must NOT, or the rotation did not actually move it.
		if _, err := from.Decrypt(ctx, k.Value, store.KeyMaterialAAD(k.Name)); err == nil {
			t.Fatalf("key %q still decrypts under the OLD KEK; it was not re-wrapped", k.Name)
		}
	}

	// Rotation is resumable: a second run is a no-op rather than a failure.
	if n, err := RotateVaultKEK(ctx, st, from, to); err != nil || n != 0 {
		t.Fatalf("second run rotated %d with err %v; want 0, nil (idempotent)", n, err)
	}
}

// TestRotateVaultKEKCoversEveryCredentialPastOnePage pins a completeness
// property of KEK rotation that today rests on an unstated convention two
// packages away: RotateVaultKEK reads every credential with
// ListCredentials(ctx, 0, 0, 0), where limit=0 means "no limit". A future
// refactor that made limit=0 mean a default page size would silently re-wrap
// only the first page and report success — the omission-class outage the
// four-kinds interface was written to prevent, arriving through a different
// door. This seeds well past any plausible default page and asserts EVERY
// credential rotates.
func TestRotateVaultKEKCoversEveryCredentialPastOnePage(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)
	target := &store.Target{Name: "web", Host: "h", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}

	const count = 250 // past the 100 default / 500 max page sizes used elsewhere
	want := make(map[int64]string, count)
	for i := range count {
		cred := &store.Credential{TargetID: target.ID, Username: fmt.Sprintf("u%03d", i), SecretType: "password"}
		if err := st.CreateCredential(ctx, cred); err != nil {
			t.Fatal(err)
		}
		plain := fmt.Sprintf("secret-%03d", i)
		enc, err := from.Encrypt(ctx, plain, store.CredentialAAD(target.ID, cred.ID))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateCredentialSecretEnc(ctx, cred.ID, enc); err != nil {
			t.Fatal(err)
		}
		want[cred.ID] = plain
	}

	n, err := RotateVaultKEK(ctx, st, from, to)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if n != count {
		t.Fatalf("rotated %d of %d credentials — rotation stopped short of the full set", n, count)
	}
	// Every single one must now decrypt under the new KEK and not the old.
	for id, plain := range want {
		got, err := st.GetCredential(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if pt, err := to.Decrypt(ctx, got.SecretEnc, store.CredentialAAD(target.ID, id)); err != nil || pt != plain {
			t.Fatalf("credential %d not rotated under the new KEK: %q %v", id, pt, err)
		}
		if _, err := from.Decrypt(ctx, got.SecretEnc, store.CredentialAAD(target.ID, id)); err == nil {
			t.Fatalf("credential %d still decrypts under the OLD KEK", id)
		}
	}
}

// TestRotateVaultKEKSecretVersions covers the fifth kind (Phase 302): the
// previous secrets kept for a restore are re-wrapped with everything else.
// Left out, -rotate-kek would report success and a later restore would put
// back a ciphertext the new KEK cannot open — found only when the account is
// already locked out and the old secret is the thing needed.
func TestRotateVaultKEKSecretVersions(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)

	target := &store.Target{Name: "web-01", Host: "10.0.0.5", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	cred := &store.Credential{TargetID: target.ID, Username: "root", SecretType: "password"}
	if err := st.CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	aad := store.CredentialAAD(target.ID, cred.ID)
	cur, err := from.Encrypt(ctx, "current-secret", aad)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCredentialSecretEnc(ctx, cred.ID, cur); err != nil {
		t.Fatal(err)
	}
	for _, old := range []string{"old-secret-1", "old-secret-2"} {
		enc, err := from.Encrypt(ctx, old, aad)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.AddCredentialSecretVersion(ctx, &store.CredentialSecretVersion{
			CredentialID: cred.ID, TargetID: target.ID, SecretEnc: enc, Reason: "rotate"}, 5); err != nil {
			t.Fatal(err)
		}
	}

	n, err := RotateVaultKEK(ctx, st, from, to)
	if err != nil || n != 3 {
		t.Fatalf("rotate: n=%d err=%v, want the credential and its two versions", n, err)
	}
	versions, err := st.ListCredentialSecretVersions(ctx, cred.ID)
	if err != nil || len(versions) != 2 {
		t.Fatalf("versions after rotation: %+v err %v", versions, err)
	}
	want := map[string]bool{"old-secret-1": true, "old-secret-2": true}
	for _, v := range versions {
		got, err := to.Decrypt(ctx, v.SecretEnc, aad)
		if err != nil || !want[got] {
			t.Fatalf("version %d does not open under the new KEK: %q, %v", v.ID, got, err)
		}
		if _, err := from.Decrypt(ctx, v.SecretEnc, aad); err == nil {
			t.Fatalf("version %d still opens under the OLD KEK; it was not re-wrapped", v.ID)
		}
	}
	if n, err := RotateVaultKEK(ctx, st, from, to); err != nil || n != 0 {
		t.Fatalf("second run rotated %d with err %v; want 0, nil (idempotent)", n, err)
	}
}

// TestRotateVaultKEKReseal: a second factor migration 0083 renamed is still
// sealed under the spelling it was enrolled with (PAMv2's Phase 15, found on a
// real upgrade from v0.1.1). The rotation opens it under that spelling, seals
// it under the one name and clears SealedAs, and a second run keeps it. Before,
// the rotation stopped at the first such row: a deployment whose people had
// enrolled under capitals could not rotate its KEK at all.
func TestRotateVaultKEKReseal(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)
	enc, _ := from.Encrypt(ctx, "TOTPSECRET", store.MFAAAD("Alice"))
	if err := st.UpsertMFAEnrollment(ctx, &store.MFAEnrollment{Username: "alice", SealedAs: "Alice", SecretEnc: enc, Confirmed: true, LastTOTPStep: 7}); err != nil {
		t.Fatal(err)
	}
	if n, err := RotateVaultKEK(ctx, st, from, to); err != nil || n != 1 {
		t.Fatalf("rotate: %d %v", n, err)
	}
	enr, _ := st.GetMFAEnrollment(ctx, "alice")
	if enr.SealedAs != "" || !enr.Confirmed || enr.LastTOTPStep != 7 {
		t.Fatalf("after the rotation: %+v", enr)
	}
	if pt, err := to.Decrypt(ctx, enr.SecretEnc, store.MFAAAD("alice")); err != nil || pt != "TOTPSECRET" {
		t.Fatalf("not sealed under the one name: %q %v", pt, err)
	}
	if n, err := RotateVaultKEK(ctx, st, from, to); err != nil || n != 0 {
		t.Fatalf("second run: %d %v", n, err)
	}
}

// TestRotateVaultKEKSharedAccounts (PAMv2's Phase 18): a shared account's one
// envelope is re-wrapped once, whether two targets hold it or none does yet,
// and its attachments then open under the new key; a second run finds
// nothing to do.
func TestRotateVaultKEKSharedAccounts(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)
	seal := func(a *store.SharedAccount, secret string) {
		if err := st.CreateSharedAccount(ctx, a); err != nil {
			t.Fatal(err)
		}
		enc, err := from.Encrypt(ctx, secret, store.SharedAccountAAD(a.ID))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetSharedAccountSecret(ctx, a.ID, enc); err != nil {
			t.Fatal(err)
		}
	}
	held, alone := &store.SharedAccount{Name: "corp-svc", Username: "svc"}, &store.SharedAccount{Name: "spare", Username: "spare"}
	seal(held, "one-password")
	seal(alone, "another")
	var attached []int64
	for _, name := range []string{"web-1", "web-2"} {
		tg := &store.Target{Name: name, Host: "10.0.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		c, err := st.AttachSharedAccount(ctx, held.ID, tg.ID)
		if err != nil {
			t.Fatal(err)
		}
		attached = append(attached, c.ID)
	}
	if n, err := RotateVaultKEK(ctx, st, from, to); err != nil || n != 2 {
		t.Fatalf("rotated %d (%v), want 2: one per account, not one per target", n, err)
	}
	for _, id := range attached {
		c, _ := st.GetCredential(ctx, id)
		if pt, err := to.Decrypt(ctx, c.SecretEnc, store.SecretAAD(c)); err != nil || pt != "one-password" {
			t.Fatalf("attachment %d under the new key: %q %v", id, pt, err)
		}
	}
	a, _ := st.GetSharedAccount(ctx, alone.ID)
	if pt, err := to.Decrypt(ctx, a.SecretEnc, store.SharedAccountAAD(a.ID)); err != nil || pt != "another" {
		t.Fatalf("an account no target holds: %q %v", pt, err)
	}
	if n, err := RotateVaultKEK(ctx, st, from, to); err != nil || n != 0 {
		t.Fatalf("second run rotated %d (%v), want 0", n, err)
	}
}

// A shared account rotated with history on keeps its old envelope as a
// version of its home attachment, sealed under store.SharedAccountAAD; a
// version kept before the credential joined the account is under its own
// store.CredentialAAD. -rotate-kek opens each under the AAD it was sealed with
// and seals it again under the same; it opened every version under
// CredentialAAD and aborted at the first of the account's.
func TestRotateVaultKEKSharedAccountVersions(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)
	acct := &store.SharedAccount{Name: "corp-svc", Username: "svc"}
	if err := st.CreateSharedAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	enc, err := from.Encrypt(ctx, "current", store.SharedAccountAAD(acct.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSharedAccountSecret(ctx, acct.ID, enc); err != nil {
		t.Fatal(err)
	}
	tg := &store.Target{Name: "home", Host: "10.0.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	c, err := st.AttachSharedAccount(ctx, acct.ID, tg.ID)
	if err != nil {
		t.Fatal(err)
	}
	keep := func(secret, aad string) int64 {
		e, err := from.Encrypt(ctx, secret, aad)
		if err != nil {
			t.Fatal(err)
		}
		v := &store.CredentialSecretVersion{CredentialID: c.ID, TargetID: tg.ID, SecretEnc: e, ReplacedBy: "test", Reason: "rotate"}
		if err := st.AddCredentialSecretVersion(ctx, v, 5); err != nil {
			t.Fatal(err)
		}
		return v.ID
	}
	accountVersion := keep("the account's previous", store.SharedAccountAAD(acct.ID))
	ownVersion := keep("before the account", store.CredentialAAD(tg.ID, c.ID))

	if _, err := RotateVaultKEK(ctx, st, from, to); err != nil {
		t.Fatalf("-rotate-kek with a shared account's versions: %v", err)
	}
	versions, _ := st.ListCredentialSecretVersions(ctx, c.ID)
	want := map[int64][2]string{
		accountVersion: {"the account's previous", store.SharedAccountAAD(acct.ID)},
		ownVersion:     {"before the account", store.CredentialAAD(tg.ID, c.ID)},
	}
	for _, v := range versions {
		w, ok := want[v.ID]
		if !ok {
			continue
		}
		if pt, err := to.Decrypt(ctx, v.SecretEnc, w[1]); err != nil || pt != w[0] {
			t.Errorf("version %d under the new key: %q %v", v.ID, pt, err)
		}
		delete(want, v.ID)
	}
	if len(want) != 0 {
		t.Fatalf("versions lost: %v", want)
	}
	if n, err := RotateVaultKEK(ctx, st, from, to); err != nil || n != 0 {
		t.Fatalf("second run rotated %d (%v), want 0", n, err)
	}
}

// TestRotateVaultKEKRotationSubscriptions (the review of 2026-12-16): a
// rotation subscription's signing secret, sealed under
// store.RotationSubscriptionAAD, is the seventh kind; Phase 26 added the
// table without the step, and after a -rotate-kek no notice could have been
// signed.
func TestRotateVaultKEKRotationSubscriptions(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)
	sub := &store.RotationSubscription{Name: "pipeline", URL: "https://hooks.example/x", Selector: "env=prod", CreatedBy: "admin"}
	if err := st.CreateRotationSubscription(ctx, sub); err != nil {
		t.Fatal(err)
	}
	enc, err := from.Encrypt(ctx, "the-signing-secret", store.RotationSubscriptionAAD(sub.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetRotationSubscriptionSecret(ctx, sub.ID, enc); err != nil {
		t.Fatal(err)
	}
	if n, err := RotateVaultKEK(ctx, st, from, to); err != nil || n != 1 {
		t.Fatalf("rotated %d (%v), want 1", n, err)
	}
	got, _ := st.GetRotationSubscription(ctx, sub.ID)
	if pt, err := to.Decrypt(ctx, got.SecretEnc, store.RotationSubscriptionAAD(sub.ID)); err != nil || pt != "the-signing-secret" {
		t.Fatalf("the secret under the new key: %q %v", pt, err)
	}
	if n, err := RotateVaultKEK(ctx, st, from, to); err != nil || n != 0 {
		t.Fatalf("second run rotated %d (%v), want 0", n, err)
	}
}

// TestRotateVaultKEKCoversWhatWasDeleted: a credential, its kept version and a
// shared account, deleted before a rotation and restored after it, open under
// the new KEK (PAMv2's Phase 37). A version from before its credential joined
// the account is under the credential's own AAD, and stays so.
func TestRotateVaultKEKCoversWhatWasDeleted(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	from, to := newVault(t), newVault(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	seal := func(plain, aad string) string {
		t.Helper()
		enc, err := from.Encrypt(ctx, plain, aad)
		must(err)
		return enc
	}
	target := &store.Target{Name: "web", Host: "h", Port: 22, OSType: "linux", Protocol: "ssh"}
	must(st.CreateTarget(ctx, target))
	cred := &store.Credential{TargetID: target.ID, Username: "root", SecretType: "password"}
	must(st.CreateCredential(ctx, cred))
	own := store.CredentialAAD(target.ID, cred.ID)
	must(st.UpdateCredentialSecretEnc(ctx, cred.ID, seal("own", own)))
	before := &store.CredentialSecretVersion{CredentialID: cred.ID, TargetID: target.ID, SecretEnc: seal("before", own), Reason: "rotate"}
	must(st.AddCredentialSecretVersion(ctx, before, 5))
	acct := &store.SharedAccount{Name: "svc", Username: "root"}
	must(st.CreateSharedAccount(ctx, acct))
	must(st.SetSharedAccountSecret(ctx, acct.ID, seal("shared", store.SharedAccountAAD(acct.ID))))
	must(st.AdoptCredential(ctx, acct.ID, cred.ID))
	after := &store.CredentialSecretVersion{CredentialID: cred.ID, TargetID: target.ID, SecretEnc: seal("after", store.SharedAccountAAD(acct.ID)), Reason: "rotate"}
	must(st.AddCredentialSecretVersion(ctx, after, 5))

	var items []int64
	for _, del := range []func(context.Context) error{
		func(c context.Context) error { return st.DeleteCredential(c, cred.ID) },
		func(c context.Context) error { return st.DeleteSharedAccount(c, acct.ID) },
	} {
		k := &store.Keep{By: "ada", Until: time.Now().Add(time.Hour)}
		must(del(store.KeepDeleted(ctx, k)))
		items = append([]int64{k.Item.ID}, items...)
	}
	n, err := RotateVaultKEK(ctx, st, from, to)
	must(err)
	if n != 3 {
		t.Fatalf("rotated %d envelopes, want the account's and two versions'", n)
	}
	if n, err := RotateVaultKEK(ctx, st, from, to); err != nil || n != 0 {
		t.Fatalf("run again: %d %v", n, err)
	}
	for _, id := range items {
		_, err := st.RestoreDeleted(ctx, id, store.RestoreOptions{At: time.Now()})
		must(err)
	}
	c, err := st.GetCredential(ctx, cred.ID)
	must(err)
	if p, err := to.Decrypt(ctx, c.SecretEnc, store.SecretAAD(c)); err != nil || p != "shared" {
		t.Fatalf("restored after the rotation: %q %v", p, err)
	}
	for _, v := range []struct {
		id          int64
		aad, secret string
	}{{before.ID, own, "before"}, {after.ID, store.SharedAccountAAD(acct.ID), "after"}} {
		got, err := st.TakeCredentialSecretVersion(ctx, v.id)
		must(err)
		if p, err := to.Decrypt(ctx, got.SecretEnc, v.aad); err != nil || p != v.secret {
			t.Fatalf("version %q restored after the rotation: %q %v", v.secret, p, err)
		}
	}
}
