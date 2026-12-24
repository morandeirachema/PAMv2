package api

// set_secret.go closes finding FU: the vault is told the secret a target
// already has.
//
// When a password is changed on the host and not through PAMv2, nothing that
// signs in with the vaulted one can put it right: a rotation, a reconcile with
// remediate=true and a credential group's rotation all present the password
// the host has just refused. What was left was to delete the credential and
// vault it again, which takes its grants, its dependents, its versions and its
// group with it, and for a shared account on every target that holds it.
//
// Here somebody who knows the password the host has now gives it to PAMv2,
// which tries it on the host and only then vaults it, on the same row. The
// host is the judge: a secret it refuses is never vaulted, whoever asks.

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
)

// setCredentialSecret is POST /api/credentials/{id}/secret {"secret",
// "accept_unverified", "rotate"}.
//
// The secret is tried against the target before anything changes. Accepted, it
// is vaulted. Refused, nothing changes, and accept_unverified does not
// override it. When the target could not say (it is off, or PAMv2 has no way
// to check a login on its protocol) nothing changes either, unless
// accept_unverified is true, and then the record says "untested".
//
// With rotate, the secret just vaulted, which a person knows, is rotated at
// once to one only the vault holds. That the rotation failed does not undo
// the vaulting: the answer says both.
func (s *Server) setCredentialSecret(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in struct {
		Secret           string `json:"secret"`
		AcceptUnverified bool   `json:"accept_unverified"`
		Rotate           bool   `json:"rotate"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Secret == "" {
		writeError(w, http.StatusUnprocessableEntity, "secret is required")
		return
	}
	cred, target, ok := s.loadCredentialTarget(w, r, id)
	if !ok || !s.gateSetSecret(w, r, cred, target, in.Rotate) {
		return
	}
	if cred.DoubleLockHolder != "" {
		writeError(w, http.StatusConflict, "this credential is DoubleLocked; remove the DoubleLock before setting its secret")
		return
	}
	if err := settableSecret(cred.SecretType, in.Secret); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	// A shared account is checked where it lives, as it is rotated there. One
	// with no home has only the target it was asked through.
	if cred.SharedAccountID != nil {
		home, homeTarget, err := s.homeAttachment(r.Context(), *cred.SharedAccountID)
		switch {
		case err == nil:
			cred, target = home, homeTarget
		case !errors.Is(err, ErrUnsupported):
			storeError(w, err)
			return
		case in.Rotate:
			writeError(w, http.StatusUnprocessableEntity, err.Error()+"; nothing was changed")
			return
		}
	}
	if in.Rotate {
		if err := s.rotatable(cred, target); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error()+"; nothing was changed")
			return
		}
	}

	ctx := r.Context()
	// Recorded before the target sees a login or the vault is opened.
	if err := s.recordUse(ctx, actorFrom(ctx), cred, target.Name, "set-secret"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit log unavailable; the secret was not tried and nothing was changed")
		return
	}
	what := fmt.Sprintf("credential:%d target:%s user:%s", cred.ID, target.Name, cred.Username)
	refuse := func(status int, reason, msg string) {
		s.audit(ctx, "credential.set_secret_refused", what+" reason:"+reason)
		writeError(w, status, msg+"; nothing was changed")
	}
	verified := "untested"
	if verifier, ok := s.verifiers[target.Protocol]; ok {
		switch err := verifier.Verify(ctx, *target, cred.Username, in.Secret); {
		case err == nil:
			verified = "yes"
		case errors.Is(err, rotate.ErrLoginRefused):
			refuse(http.StatusUnprocessableEntity, "login-refused", "the target refused this secret")
			return
		case !in.AcceptUnverified:
			refuse(http.StatusBadGateway, "unverified", err.Error()+" (accept_unverified vaults it untested)")
			return
		}
	} else if !in.AcceptUnverified {
		refuse(http.StatusUnprocessableEntity, "no-check",
			fmt.Sprintf("PAMv2 cannot check a login on protocol %q (accept_unverified vaults it untested)", target.Protocol))
		return
	}
	// The secret the vault holds already is not vaulted again: that would only
	// make an old secret look new to the hygiene report and the lifecycle
	// worker. Asked after the target has answered, so that this is no way to
	// test guesses at the vaulted secret without a login on record at the host.
	aad := store.SecretAAD(cred)
	if old, err := s.vault.Decrypt(ctx, cred.SecretEnc, aad); err == nil && subtle.ConstantTimeCompare([]byte(old), []byte(in.Secret)) == 1 {
		refuse(http.StatusConflict, "unchanged", "the vault already holds this secret")
		return
	}

	// A client that hangs up from here on does not leave it half done.
	pctx := context.WithoutCancel(ctx)
	enc, err := s.vault.Encrypt(pctx, in.Secret, aad)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encryption failed; nothing was changed")
		return
	}
	if err := s.displaceSecret(pctx, cred, enc); errors.Is(err, store.ErrConflict) {
		refuse(http.StatusConflict, "changed-meanwhile", "the vaulted secret was replaced while this one was being checked")
		return
	} else if err != nil {
		storeError(w, err)
		return
	}
	if cred.SecretType == store.SecretTypePassword && s.passwordHistoryCount > 0 {
		// Best-effort, as in rotateCredential: it only keeps a later rotation
		// from drawing this password.
		if err := s.store.RecordPasswordHistory(pctx, cred.ID, hashHex(in.Secret), time.Now(), s.passwordHistoryCount); err != nil {
			s.log.Warn("recording password history failed", "credential", cred.ID, "err", err)
		}
	}
	s.audit(pctx, "credential.set_secret", what+" verified:"+verified)

	out := map[string]any{"id": cred.ID, "target": target.Name, "username": cred.Username, "verified": verified}
	if in.Rotate {
		fresh, err := s.store.GetCredential(pctx, cred.ID)
		var at time.Time
		if err == nil {
			at, err = s.rotateRecorded(ctx, fresh, target)
		}
		out["rotated"] = err == nil
		if err != nil {
			out["rotate_error"] = err.Error()
		} else {
			out["rotated_at"] = at
		}
	} else if deps, err := s.store.ListCredentialDependencies(pctx, cred.ID); err == nil && len(deps) > 0 {
		// Only a rotation writes to the services that log on as this account.
		out["dependents_not_updated"] = len(deps)
	}
	writeJSON(w, http.StatusOK, out)
}

// gateSetSecret asks what a rotation of cred would, once per target: each gate
// may spend a single-use approval. A shared account's secret is injected at
// every target that holds it, so the caller must reach them all; so too for a
// credential group, when the rotation asked for will change every member. The
// target's personal safe is asked as when the credential was made.
func (s *Server) gateSetSecret(w http.ResponseWriter, r *http.Request, cred *store.Credential, target *store.Target, rotates bool) bool {
	const action = "credential.set_secret"
	if !s.guardPersonalTargetWrite(w, r, target) {
		return false
	}
	if rotates && cred.SharedAccountID == nil {
		g, err := s.groupOf(r.Context(), cred.ID)
		if err != nil {
			storeError(w, err)
			return false
		}
		if g != nil {
			return s.gateGroup(w, r, g) // cred is one of its members
		}
	}
	return s.gateVaultedSecret(w, r, cred, target, action)
}

// gateVaultedSecret gates a person's choice of the secret the vault holds for
// cred, which is asked for wherever that secret is injected: a shared
// account's at every target holding it (finding FX), a credential's own at
// its target.
func (s *Server) gateVaultedSecret(w http.ResponseWriter, r *http.Request, cred *store.Credential, target *store.Target, action string) bool {
	if cred.SharedAccountID == nil {
		return s.gateCredentialAccess(w, r, target, &cred.ID, cred.Username, action, auth.ActionReach)
	}
	a, err := s.store.GetSharedAccount(r.Context(), *cred.SharedAccountID)
	if err != nil {
		storeError(w, err)
		return false
	}
	return s.gateSharedAccountReach(w, r, a, action)
}

// settableSecret reports why secret cannot be the secret of a credential of
// this type. Only what signs an account in on a host is set this way; and a
// key where a password belongs, or the reverse, would sign in once and then
// be rotated as what it is not.
func settableSecret(secretType, secret string) error {
	_, err := ssh.ParseRawPrivateKey([]byte(secret))
	var locked *ssh.PassphraseMissingError
	isKey := err == nil || errors.As(err, &locked)
	switch secretType {
	case store.SecretTypePassword:
		if isKey {
			return errors.New("this credential is a password, and the secret given is a private key")
		}
	case store.SecretTypeSSHKey:
		if err != nil {
			return errors.New("this credential is an ssh_key: give an unencrypted private key in PEM or OpenSSH form")
		}
	default:
		return fmt.Errorf("only a password or an ssh_key can be set, and this credential is a %s", secretType)
	}
	return nil
}

// rotatable reports why the server could not rotate cred at target, before
// anything is done.
func (s *Server) rotatable(cred *store.Credential, target *store.Target) error {
	rotator, ok := s.rotators[target.Protocol]
	if !ok {
		return fmt.Errorf("%w: no rotator for protocol %q", ErrUnsupported, target.Protocol)
	}
	if _, ok := rotator.(rotate.KeyRotator); cred.SecretType == store.SecretTypeSSHKey && !ok {
		return fmt.Errorf("%w: key rotation not supported for protocol %q", ErrUnsupported, target.Protocol)
	}
	return nil
}

// displaceSecret makes enc cred's current secret and keeps the one it
// displaces as a version, whatever PAM_SECRET_VERSIONS says, as a restore
// does: a secret set by hand can be wrong, and must be undoable. The version
// is written first, so there is no moment when the old secret is nowhere, and
// is taken out again if the swap does not happen. ErrConflict when the vault
// no longer holds the secret cred was read with.
func (s *Server) displaceSecret(ctx context.Context, cred *store.Credential, enc string) error {
	var kept *store.CredentialSecretVersion
	if cred.SecretEnc != "" {
		kept = &store.CredentialSecretVersion{
			CredentialID: cred.ID, TargetID: cred.TargetID, SecretEnc: cred.SecretEnc, ReplacedBy: actorFrom(ctx), Reason: "set",
		}
		if err := s.store.AddCredentialSecretVersion(ctx, kept, max(s.secretVersions, 1)); err != nil {
			return err
		}
	}
	err := s.store.SwapCredentialSecret(store.WithRotationCause(ctx, store.RotationCauseSet), cred.ID, cred.SecretEnc, enc, time.Now().UTC())
	if err != nil && kept != nil {
		if _, terr := s.store.TakeCredentialSecretVersion(ctx, kept.ID); terr != nil && !errors.Is(terr, store.ErrNotFound) {
			s.log.Warn("a version of a secret that was not displaced is left", "credential", cred.ID, "err", terr)
		}
	}
	return err
}
