// Package maint holds offline maintenance operations for PAMv1.
package maint

import (
	"context"
	"fmt"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// RotateVaultKEK re-encrypts every vaulted secret from the `from` vault to the
// `to` vault, preserving each secret's AAD binding, and returns how many were
// re-encrypted. Run it offline (nothing else writing secrets), then switch the
// server to the new key.
//
// "Every vaulted secret" means all four kinds, and the list is exhaustive on
// purpose — anything missed here is a secret the server can no longer decrypt
// after the switch:
//
//  1. credentials          (store.CredentialAAD)
//  2. TOTP enrollments     (store.MFAAAD; opened with store.MFASecretAAD)
//  3. secret config values (store.ConfigAAD) — LDAP bind password, SSO secrets
//  4. key custody          (store.KeyMaterialAAD) — SSH host key, ZSP CA key,
//     and the broker audit-chain HMAC key + signing seed when they are
//     custody-held rather than set in the environment
//  5. credential secret versions (store.CredentialAAD) — the previous secrets
//     PAM_SECRET_VERSIONS keeps for a restore (Phase 302). Left out, a
//     restore after a rotation would put back a ciphertext nothing can open.
//
// Each step is idempotent: if a secret already decrypts under `to`, a previous
// interrupted run rotated it, so it is skipped rather than failed on. That makes
// the whole operation safely resumable instead of leaving a half-rotated store.
//
// NOT covered, and it cannot be: sealed session recordings carry their own data
// key wrapped by the KEK inside each FILE, not in the store. Re-wrapping them
// here would rewrite the file bytes and so invalidate the SHA-256 recorded in
// the audit trail and the recording hash chain — destroying the tamper evidence
// the recordings exist to provide. The old KEK must therefore be retained for as
// long as sealed recordings are kept; the caller warns about this.
// VaultRotationStore is the slice of the store -rotate-kek needs: every place a
// KEK-wrapped value is persisted, listed as four explicit pairs rather than
// taken as the whole 149-method store.Store.
//
// The list is the point. The bug this function shipped once was OMISSION — key
// custody was added in Phase 42 and the rotation was never taught about it, so
// the documented procedure re-wrapped three kinds, reported success, and left
// the server unable to start because the fourth was still sealed under the old
// KEK. Naming the four in the signature puts the exhaustive set where a reviewer
// reads it, instead of leaving them to reconstruct it from the body.
type VaultRotationStore interface {
	// Credentials — the vaulted secrets themselves.
	ListCredentials(ctx context.Context, targetID int64, limit int, afterID int64) ([]store.Credential, error)
	UpdateCredentialSecretEnc(ctx context.Context, id int64, secretEnc string) error
	// MFA enrollments — each TOTP secret is wrapped too.
	ListMFAEnrollments(ctx context.Context) ([]store.MFAEnrollment, error)
	UpsertMFAEnrollment(ctx context.Context, e *store.MFAEnrollment) error
	// Settings — a stored configuration override may hold a secret.
	ListSettings(ctx context.Context) ([]store.Setting, error)
	PutSetting(ctx context.Context, s *store.Setting) error
	// Key custody — the SSH host key, the ZSP CA, the broker and bus keys. The
	// kind that was missed.
	ListKeyMaterial(ctx context.Context) ([]store.KeyMaterial, error)
	UpdateKeyMaterial(ctx context.Context, name, value string) error
	// Credential secret versions (Phase 302) — the fifth kind, added WITH the
	// table that holds it, which is the lesson of the fourth.
	ListCredentialSecretVersions(ctx context.Context, credentialID int64) ([]store.CredentialSecretVersion, error)
	UpdateCredentialSecretVersionEnc(ctx context.Context, id int64, secretEnc string) error
	// Shared accounts (PAMv2's Phase 18) — the sixth kind, again with its
	// table: one envelope that many credentials read, and that an account no
	// target holds yet still has.
	ListSharedAccounts(ctx context.Context) ([]store.SharedAccount, error)
	GetSharedAccount(ctx context.Context, id int64) (*store.SharedAccount, error)
	SetSharedAccountSecret(ctx context.Context, id int64, secretEnc string) error
	// Rotation subscriptions (PAMv2's Phase 26) — the seventh kind: each
	// subscription's signing secret. Phase 26 added the table without this
	// step, the omission the fourth kind taught; the review of 2026-12-16
	// found it, after which every notice would have failed to open its
	// secret, been retried for a day, and been given up on.
	ListRotationSubscriptions(ctx context.Context) ([]store.RotationSubscription, error)
	GetRotationSubscription(ctx context.Context, id int64) (*store.RotationSubscription, error)
	SetRotationSubscriptionSecret(ctx context.Context, id int64, secretEnc string) error
	// What was deleted and can come back (PAMv2's Phase 37) — the eighth
	// kind: left out, whatever is restored after a rotation could not be
	// opened by anybody.
	ListDeletedSecrets(ctx context.Context) ([]store.DeletedSecret, error)
	UpdateDeletedSecretEnc(ctx context.Context, id int64, secretEnc string) error
}

// RotateVaultKEK re-encrypts every KEK-wrapped secret in the store — vaulted
// credentials, MFA enrollments, secret-bearing settings and custody key
// material — from the `from` vault to the `to` vault, and returns how many
// items were rewritten. It reads each kind with an unlimited list so the
// rotation is complete: a partial rewrite would report success yet leave the
// server unable to start on a secret still sealed under the old KEK.
func RotateVaultKEK(ctx context.Context, st VaultRotationStore, from, to *vault.Vault) (int, error) {
	n := 0

	// limit=0 means UNLIMITED here (pgstore → LIMIT NULL, memstore → no
	// truncation), so this reads EVERY credential in one call. Rotation must be
	// complete: a first-page-only rewrite would report success and strand the
	// rest under the old KEK — the omission-class outage the four-kinds interface
	// exists to prevent, back through a different door. That the completeness
	// rests on this convention two packages away is pinned by
	// TestRotateVaultKEKCoversEveryCredentialPastOnePage.
	creds, err := st.ListCredentials(ctx, 0, 0, 0)
	if err != nil {
		return n, fmt.Errorf("list credentials: %w", err)
	}
	for _, c := range creds {
		if c.SecretEnc == "" {
			continue // a credential with no secret yet: an OAuth login nobody completed (PAMv2's Phase 5)
		}
		if c.SharedAccountID != nil {
			continue // its account's envelope, re-wrapped once below
		}
		aad := store.SecretAAD(&c)
		// Idempotent/resumable: if this secret already decrypts under the new KEK
		// (a prior run rotated it before crashing), skip it rather than failing on
		// the `from` decrypt and stranding the store in a mixed-key state.
		if _, err := to.Decrypt(ctx, c.SecretEnc, aad); err == nil {
			continue
		}
		plain, err := from.Decrypt(ctx, c.SecretEnc, aad)
		if err != nil {
			return n, fmt.Errorf("credential %d decrypt: %w", c.ID, err)
		}
		enc, err := to.Encrypt(ctx, plain, aad)
		if err != nil {
			return n, fmt.Errorf("credential %d encrypt: %w", c.ID, err)
		}
		if err := st.UpdateCredentialSecretEnc(ctx, c.ID, enc); err != nil {
			return n, fmt.Errorf("credential %d update: %w", c.ID, err)
		}
		n++
	}

	accounts, err := st.ListSharedAccounts(ctx)
	if err != nil {
		return n, fmt.Errorf("list shared accounts: %w", err)
	}
	for _, listed := range accounts {
		a, err := st.GetSharedAccount(ctx, listed.ID) // the list carries no envelope
		if err != nil {
			return n, fmt.Errorf("shared account %d: %w", listed.ID, err)
		}
		if a.SecretEnc == "" {
			continue
		}
		aad := store.SharedAccountAAD(a.ID)
		if _, err := to.Decrypt(ctx, a.SecretEnc, aad); err == nil {
			continue
		}
		plain, err := from.Decrypt(ctx, a.SecretEnc, aad)
		if err != nil {
			return n, fmt.Errorf("shared account %d decrypt: %w", a.ID, err)
		}
		enc, err := to.Encrypt(ctx, plain, aad)
		if err != nil {
			return n, fmt.Errorf("shared account %d encrypt: %w", a.ID, err)
		}
		if err := st.SetSharedAccountSecret(ctx, a.ID, enc); err != nil {
			return n, fmt.Errorf("shared account %d update: %w", a.ID, err)
		}
		n++
	}

	subs, err := st.ListRotationSubscriptions(ctx)
	if err != nil {
		return n, fmt.Errorf("list rotation subscriptions: %w", err)
	}
	for _, listed := range subs {
		sub, err := st.GetRotationSubscription(ctx, listed.ID)
		if err != nil {
			return n, fmt.Errorf("rotation subscription %d: %w", listed.ID, err)
		}
		if sub.SecretEnc == "" {
			continue
		}
		aad := store.RotationSubscriptionAAD(sub.ID)
		if _, err := to.Decrypt(ctx, sub.SecretEnc, aad); err == nil {
			continue
		}
		plain, err := from.Decrypt(ctx, sub.SecretEnc, aad)
		if err != nil {
			return n, fmt.Errorf("rotation subscription %d decrypt: %w", sub.ID, err)
		}
		enc, err := to.Encrypt(ctx, plain, aad)
		if err != nil {
			return n, fmt.Errorf("rotation subscription %d encrypt: %w", sub.ID, err)
		}
		if err := st.SetRotationSubscriptionSecret(ctx, sub.ID, enc); err != nil {
			return n, fmt.Errorf("rotation subscription %d update: %w", sub.ID, err)
		}
		n++
	}

	enrollments, err := st.ListMFAEnrollments(ctx)
	if err != nil {
		return n, fmt.Errorf("list mfa: %w", err)
	}
	for _, e := range enrollments {
		// A secret migration 0083 renamed is opened under the spelling it was
		// sealed with (SealedAs) and sealed again under the one name, which
		// clears it: a rotated row is always under MFAAAD(Username).
		aad := store.MFAAAD(e.Username)
		if e.SealedAs == "" {
			if _, err := to.Decrypt(ctx, e.SecretEnc, aad); err == nil {
				continue // already rotated under the new KEK
			}
		}
		plain, err := from.Decrypt(ctx, e.SecretEnc, store.MFASecretAAD(e.Username, e.SealedAs))
		if err != nil {
			return n, fmt.Errorf("mfa %s decrypt: %w", e.Username, err)
		}
		enc, err := to.Encrypt(ctx, plain, aad)
		if err != nil {
			return n, fmt.Errorf("mfa %s encrypt: %w", e.Username, err)
		}
		e.SecretEnc, e.SealedAs = enc, ""
		if err := st.UpsertMFAEnrollment(ctx, &e); err != nil {
			return n, fmt.Errorf("mfa %s update: %w", e.Username, err)
		}
		n++
	}

	// Config settings (Phase 12): the secret ones (LDAP bind password, SSO client
	// secrets) are vault-encrypted with ConfigAAD and MUST be re-wrapped too, or the
	// server can't decrypt them after the master key is switched (and can't boot).
	settings, err := st.ListSettings(ctx)
	if err != nil {
		return n, fmt.Errorf("list settings: %w", err)
	}
	for _, sg := range settings {
		if !sg.Secret {
			continue
		}
		aad := store.ConfigAAD(sg.Key)
		if _, err := to.Decrypt(ctx, sg.Value, aad); err == nil {
			continue // already rotated under the new KEK
		}
		plain, err := from.Decrypt(ctx, sg.Value, aad)
		if err != nil {
			return n, fmt.Errorf("setting %s decrypt: %w", sg.Key, err)
		}
		enc, err := to.Encrypt(ctx, plain, aad)
		if err != nil {
			return n, fmt.Errorf("setting %s encrypt: %w", sg.Key, err)
		}
		sg.Value = enc
		if err := st.PutSetting(ctx, &sg); err != nil {
			return n, fmt.Errorf("setting %s update: %w", sg.Key, err)
		}
		n++
	}

	// Shared key custody (Phase 42): the SSH proxy host key and the Zero Standing
	// Privilege CA key live in the store as vault envelopes too. They MUST be
	// re-wrapped here. Leaving them out was a real outage: `-rotate-kek` reported
	// success, and the next startup called keycustody.Ensure, read back an
	// envelope still sealed under the OLD key, failed to unwrap it, and treated
	// that as fatal — correctly, since silently regenerating a host key or a CA is
	// exactly the MITM-shaped event Phase 42 exists to prevent. The naive recovery
	// (deleting the rows) causes that very event.
	keys, err := st.ListKeyMaterial(ctx)
	if err != nil {
		return n, fmt.Errorf("list key material: %w", err)
	}
	for _, k := range keys {
		aad := store.KeyMaterialAAD(k.Name)
		if _, err := to.Decrypt(ctx, k.Value, aad); err == nil {
			continue // already rotated under the new KEK
		}
		plain, err := from.Decrypt(ctx, k.Value, aad)
		if err != nil {
			return n, fmt.Errorf("key material %s decrypt: %w", k.Name, err)
		}
		enc, err := to.Encrypt(ctx, plain, aad)
		if err != nil {
			return n, fmt.Errorf("key material %s encrypt: %w", k.Name, err)
		}
		if err := st.UpdateKeyMaterial(ctx, k.Name, enc); err != nil {
			return n, fmt.Errorf("key material %s update: %w", k.Name, err)
		}
		n++
	}

	// Credential secret versions (Phase 302): previous secrets kept for a
	// restore, each under the AAD its credential's secret had when it was
	// kept. Read unscoped (credential 0), so every version of every
	// credential is re-wrapped. A version of a credential a shared account
	// attaches (PAMv2's Phase 18) was the account's envelope, sealed under
	// store.SharedAccountAAD; one kept before the credential joined an
	// account is under its own store.CredentialAAD. Each is opened under the
	// AAD it was sealed with and sealed again under the same.
	byID := make(map[int64]*store.Credential, len(creds))
	for i := range creds {
		byID[creds[i].ID] = &creds[i]
	}
	versions, err := st.ListCredentialSecretVersions(ctx, 0)
	if err != nil {
		return n, fmt.Errorf("list secret versions: %w", err)
	}
	for _, v := range versions {
		aads := []string{store.CredentialAAD(v.TargetID, v.CredentialID)}
		if c := byID[v.CredentialID]; c != nil && c.SharedAccountID != nil {
			aads = []string{store.SecretAAD(c), aads[0]}
		}
		enc, err := rewrapUnder(ctx, from, to, v.SecretEnc, aads)
		if err != nil {
			return n, fmt.Errorf("secret version %d %w", v.ID, err)
		}
		if enc == "" {
			continue
		}
		if err := st.UpdateCredentialSecretVersionEnc(ctx, v.ID, enc); err != nil {
			return n, fmt.Errorf("secret version %d update: %w", v.ID, err)
		}
		n++
	}

	// What was deleted and can come back (PAMv2's Phase 37): the envelopes of
	// credentials, of their versions and of shared accounts, each under the
	// AAD it had, which it will need again.
	deleted, err := st.ListDeletedSecrets(ctx)
	if err != nil {
		return n, fmt.Errorf("list deleted secrets: %w", err)
	}
	for _, d := range deleted {
		enc, err := rewrapUnder(ctx, from, to, d.SecretEnc, d.AADs())
		if err != nil {
			return n, fmt.Errorf("deleted secret %d (credential %d) %w", d.ID, d.CredentialID, err)
		}
		if enc == "" {
			continue
		}
		if err := st.UpdateDeletedSecretEnc(ctx, d.ID, enc); err != nil {
			return n, fmt.Errorf("deleted secret %d update: %w", d.ID, err)
		}
		n++
	}
	return n, nil
}

// rewrapUnder re-encrypts an envelope sealed under one of aads, keeping that
// AAD. It answers "" for one a previous run already rotated.
func rewrapUnder(ctx context.Context, from, to *vault.Vault, sealed string, aads []string) (string, error) {
	for _, aad := range aads {
		if _, err := to.Decrypt(ctx, sealed, aad); err == nil {
			return "", nil
		}
	}
	for _, aad := range aads {
		plain, err := from.Decrypt(ctx, sealed, aad)
		if err != nil {
			continue
		}
		enc, err := to.Encrypt(ctx, plain, aad)
		if err != nil {
			return "", fmt.Errorf("encrypt: %w", err)
		}
		return enc, nil
	}
	return "", fmt.Errorf("decrypt: under none of its AADs")
}
