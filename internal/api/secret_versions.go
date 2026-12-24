package api

// secret_versions.go is Phase 302: the last few secrets a credential held are
// kept — still encrypted — so a rotation that went wrong can be undone from
// the vault.
//
// Rotation overwrote. The old secret was gone the moment the new one was
// persisted, which is right when the rotation worked and catastrophic when it
// did not: a target restored from last night's snapshot, a directory that
// replicated the change to only some controllers, a device that accepted the
// command and kept its old password. The vault then holds a secret the
// account does not have, and the one that still works exists nowhere.
// PAM_SECRET_VERSIONS keeps the previous N.
//
// What is kept is the ciphertext exactly as it sat in the credential row, so
// a version is readable by exactly whoever the credential's own secret is
// readable by, and restoring one moves a ciphertext back with no plaintext
// written anywhere. A version is never revealed directly: restore it, and the
// credential's ordinary reveal — with its grants, approvals and audit — is
// the way to read it.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
)

// keepSecretVersion records oldEnc as a version of cred, when history is on.
// Best-effort by design, like the password-history write beside it in
// rotateCredential: the rotation has already succeeded and the new secret is
// vaulted, so a failure here must not fail it — it is audited, because it
// means the next "undo" will not be there.
//
// A DoubleLocked secret is never kept. DoubleLock promises that an
// administrator cannot read that secret alone; rotation clears the lock, and
// a kept version would then be restorable and revealable by exactly the
// administrator the lock existed to stop.
func (s *Server) keepSecretVersion(ctx context.Context, cred *store.Credential, oldEnc, reason string) {
	if s.secretVersions <= 0 || oldEnc == "" || cred.DoubleLockHolder != "" || !cred.OpensSessions() {
		return
	}
	v := &store.CredentialSecretVersion{
		CredentialID: cred.ID, TargetID: cred.TargetID, SecretEnc: oldEnc, ReplacedBy: actorFrom(ctx), Reason: reason,
	}
	if err := s.store.AddCredentialSecretVersion(ctx, v, s.secretVersions); err != nil {
		s.audit(ctx, "credential.version_failed", fmt.Sprintf("credential:%d reason:%s error:not-kept", cred.ID, reason))
		s.log.Warn("previous secret not kept as a version", "credential", cred.ID, "err", err)
	}
}

// secretVersionOut is a version as the API shows it: when it stopped being
// current, who replaced it and how. Never the secret.
type secretVersionOut struct {
	ID         int64     `json:"id"`
	ReplacedAt time.Time `json:"replaced_at"`
	ReplacedBy string    `json:"replaced_by"`
	Reason     string    `json:"reason"`
}

// listSecretVersions returns a credential's kept versions, newest first.
func (s *Server) listSecretVersions(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	cred, _, ok := s.loadCredentialTarget(w, r, id)
	if !ok {
		return
	}
	versions, err := s.store.ListCredentialSecretVersions(r.Context(), cred.ID)
	if err != nil {
		storeError(w, err)
		return
	}
	out := make([]secretVersionOut, 0, len(versions))
	for _, v := range versions {
		out = append(out, secretVersionOut{ID: v.ID, ReplacedAt: v.ReplacedAt, ReplacedBy: v.ReplacedBy, Reason: v.Reason})
	}
	writeJSON(w, http.StatusOK, out)
}

// restoreSecretVersion puts a kept version back as the credential's current
// secret. It changes the VAULT, not the target: it is for when the vault and
// the target disagree and the target is right. What it displaces is kept as a
// version in turn, so a restore can itself be undone.
//
// It is gated as rotation is — `manage_credentials`, then the credential's
// own grants, approval window and vendor contract — because it decides what
// secret the proxy will inject next. It is refused on a DoubleLocked
// credential, whose second ciphertext it could not keep in step.
//
// Where a verifier exists for the target's protocol the restored secret is
// tried against the target, and the answer says whether it logged in. A
// restore that does not verify is still done — the operator asked for it and
// may know something the verifier cannot see — but it says so.
func (s *Server) restoreSecretVersion(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	vid, ok := idParamNamed(w, r, "vid")
	if !ok {
		return
	}
	cred, target, ok := s.loadCredentialTarget(w, r, id)
	if !ok {
		return
	}
	if !s.gateCredentialAccess(w, r, target, &cred.ID, cred.Username, "credential.version_restore", auth.ActionReach) {
		return
	}
	if cred.DoubleLockHolder != "" {
		writeError(w, http.StatusConflict, "this credential is DoubleLocked; remove the DoubleLock before restoring a version")
		return
	}
	// The version must be one of THIS credential's — an id that belongs to
	// another credential answers exactly as one that does not exist.
	versions, err := s.store.ListCredentialSecretVersions(r.Context(), cred.ID)
	if err != nil {
		storeError(w, err)
		return
	}
	var chosen *store.CredentialSecretVersion
	for i := range versions {
		if versions[i].ID == vid {
			chosen = &versions[i]
		}
	}
	if chosen == nil {
		storeError(w, store.ErrNotFound)
		return
	}
	// Open it BEFORE anything is changed: a version this vault cannot decrypt
	// (sealed under a KEK since retired, or damaged) must not become the
	// current secret, where the next session would discover it.
	aad := store.SecretAAD(cred)
	secret, err := s.vault.Decrypt(r.Context(), chosen.SecretEnc, aad)
	if err != nil {
		s.audit(r.Context(), "credential.decrypt_failed", fmt.Sprintf("credential:%d target:%s op:version-restore version:%d", cred.ID, target.Name, vid))
		writeError(w, http.StatusInternalServerError, "this version cannot be decrypted; nothing was changed")
		return
	}
	taken, err := s.store.TakeCredentialSecretVersion(r.Context(), vid)
	if err != nil {
		storeError(w, err) // a concurrent restore took it first
		return
	}
	// From here the version is out of the table; finish with a context a
	// client disconnect cannot cancel, as rotation does.
	pctx := context.WithoutCancel(r.Context())
	// What is being displaced is kept, whatever the setting says now: a
	// restore must be undoable even on a deployment that has since turned
	// history off, or it would destroy the secret it replaces.
	keep := s.secretVersions
	if keep < 1 {
		keep = 1
	}
	displaced := &store.CredentialSecretVersion{
		CredentialID: cred.ID, TargetID: cred.TargetID, SecretEnc: cred.SecretEnc, ReplacedBy: actorFrom(pctx), Reason: "restore",
	}
	if cred.SecretEnc != "" {
		if err := s.store.AddCredentialSecretVersion(pctx, displaced, keep); err != nil {
			// Put the taken version back rather than lose either secret.
			_ = s.store.AddCredentialSecretVersion(pctx, taken, keep)
			storeError(w, err)
			return
		}
	}
	if err := s.store.UpdateCredentialSecretEnc(pctx, cred.ID, taken.SecretEnc); err != nil {
		_ = s.store.AddCredentialSecretVersion(pctx, taken, keep+1)
		storeError(w, err)
		return
	}
	verified := "untested"
	if verifier, ok := s.verifiers[target.Protocol]; ok {
		// A host that did not answer has not said no.
		if verr := verifier.Verify(pctx, *target, cred.Username, secret); verr == nil {
			verified = "yes"
		} else if errors.Is(verr, rotate.ErrLoginRefused) {
			verified = "no"
		}
	}
	s.audit(pctx, "credential.version_restore",
		fmt.Sprintf("credential:%d target:%s user:%s version:%d replaced_at:%s verified:%s",
			cred.ID, target.Name, cred.Username, vid, taken.ReplacedAt.UTC().Format(time.RFC3339), verified))
	writeJSON(w, http.StatusOK, map[string]any{
		"id": cred.ID, "target": target.Name, "username": cred.Username,
		"restored_version": vid, "verified": verified,
	})
}
