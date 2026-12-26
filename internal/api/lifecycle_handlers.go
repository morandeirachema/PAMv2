package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
)

// ErrUnsupported marks a rotation that cannot be attempted (wrong secret type or
// a protocol with no rotator) — a client precondition, not a target failure.
var ErrUnsupported = errors.New("rotation unsupported")

// ErrPrevalidation marks a rotation refused BEFORE anything was changed,
// because a declared consumer of the account could not be validated (Phase
// 292, PAM_ROTATE_PREVALIDATE). It is neither a client precondition nor a
// target failure: the target was never touched and the vaulted secret is
// still the valid one.
var ErrPrevalidation = errors.New("rotation pre-validation failed")

// --- credential rotation ---

// rotateCredentialHandler generates a fresh strong secret, sets it on the target
// over the target's protocol (SSH/WinRM), then re-vaults it and stamps
// rotated_at. The new secret is never returned — it lives only in the vault, to
// be injected just-in-time by the proxy.
func (s *Server) rotateCredentialHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	cred, target, ok := s.loadCredentialTarget(w, r, id)
	if !ok {
		return
	}
	s.rotateAt(w, r, cred, target)
}

// changedByRotation lists what a rotation of cred changes, and so what whoever
// asks for one must be allowed on: every member of its group (Phase 315); for
// a shared account's attachment, the target named and the home the change is
// made at, once for every target holding it (PAMv2's Phase 18); else the
// credential alone. When it fails it still lists the credential named, which
// is gated before the caller is told why.
func (s *Server) changedByRotation(ctx context.Context, cred *store.Credential, target *store.Target) ([]heldAccount, error) {
	named := []heldAccount{{target, &cred.ID, cred.Username}}
	if cred.SharedAccountID != nil {
		home, homeTarget, err := s.rotationAtHome(ctx, cred, target)
		if err != nil || home.ID == cred.ID {
			return named, err
		}
		return append(named, heldAccount{homeTarget, &home.ID, home.Username}), nil
	}
	g, err := s.groupOf(ctx, cred.ID)
	if err != nil || g == nil {
		return named, err
	}
	members, err := s.heldByGroup(ctx, g)
	if err != nil {
		return named, err
	}
	return members, nil
}

// rotateAt is the rotation of one credential, gated and answered: the
// credential's own endpoint and a shared account's (rotateSharedAccount) both
// end here.
func (s *Server) rotateAt(w http.ResponseWriter, r *http.Request, cred *store.Credential, target *store.Target) {
	// Rotation is a credential-touching path, so it obeys the same per-target
	// grants, approval window and vendor-contract gate as reveal, checkout and
	// connect. Without this, `manage_credentials` alone changed a production
	// password on a target the holder could neither connect to nor reveal —
	// outside any approval window, and for a vendor account after its contract
	// closed. The agent-facing rotate_credential tool was gated for exactly this
	// in Phase 52c (SECURITY-GAPS finding M); the human endpoint was not.
	changed, err := s.changedByRotation(r.Context(), cred, target)
	if !s.gateEach(w, r, changed, "credential.rotate") {
		return
	}
	if err == nil {
		cred, target, err = s.rotationAtHome(r.Context(), cred, target)
	}
	if errors.Is(err, ErrUnsupported) {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	rotatedAt, err := s.rotateRecorded(r.Context(), cred, target)
	if errors.Is(err, ErrUnsupported) {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if errors.Is(err, errAuditUnavailable) {
		writeError(w, http.StatusServiceUnavailable, "audit log unavailable; rotation refused, the target was not touched")
		return
	}
	if errors.Is(err, ErrPrevalidation) {
		// Nothing was attempted, so this is not a credential.rotate_failed:
		// prevalidateDependencies already wrote the row that says which
		// consumer stopped it. 424 rather than 502 — the target is fine, a
		// thing the rotation depends on is not.
		writeError(w, http.StatusFailedDependency, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "rotation failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": cred.ID, "target": target.Name, "username": cred.Username,
		"rotated": true, "rotated_at": rotatedAt,
	})
}

// rotateRecorded is rotateCredential as an administrator asks for it, with the
// row that says how it ended. A rotation that never began (no rotator, no
// audit trail, a dependent that stopped it) has no such row: what stopped it
// is recorded where it was found.
func (s *Server) rotateRecorded(ctx context.Context, cred *store.Credential, target *store.Target) (time.Time, error) {
	at, err := s.rotateCredential(store.WithRotationCause(ctx, store.RotationCauseAdministrator), cred, target)
	switch {
	case err == nil:
		s.audit(ctx, "credential.rotate",
			fmt.Sprintf("credential:%d target:%s user:%s", cred.ID, target.Name, cred.Username))
	case errors.Is(err, ErrUnsupported), errors.Is(err, errAuditUnavailable), errors.Is(err, ErrPrevalidation):
	default:
		s.audit(ctx, "credential.rotate_failed",
			fmt.Sprintf("credential:%d target:%s error:%v", cred.ID, target.Name, err))
		s.log.Error("credential rotation failed", "credential", cred.ID, "target", target.Name, "err", err)
	}
	return at, err
}

// maxPasswordGenerationAttempts bounds generateUnusedPassword's retry loop.
// Never realistically exhausted — a policy's random password space dwarfs any
// configured history depth — but an unbounded retry loop is a worse failure
// mode than a clear error naming the actual (implausible) cause.
const maxPasswordGenerationAttempts = 10

// generateUnusedPassword draws a candidate from s.passwordPolicy and, when
// PAM_PASSWORD_HISTORY_COUNT is set, rejects one that collides with the
// credential's recent rotation hashes (Phase 120) — retrying rather than
// reusing, since a policy that promises no-reuse must not silently break that
// promise the one time chance produces a repeat.
func (s *Server) generateUnusedPassword(ctx context.Context, credentialID int64) (string, error) {
	for attempt := 0; attempt < maxPasswordGenerationAttempts; attempt++ {
		candidate, err := rotate.GeneratePassword(s.passwordPolicy)
		if err != nil {
			return "", fmt.Errorf("password generation failed")
		}
		if s.passwordHistoryCount <= 0 {
			return candidate, nil
		}
		recent, err := s.store.RecentPasswordHashes(ctx, credentialID, s.passwordHistoryCount)
		if err != nil {
			return "", fmt.Errorf("password history lookup failed: %w", err)
		}
		if !slices.Contains(recent, hashHex(candidate)) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("could not generate a password outside the reuse history after %d attempts", maxPasswordGenerationAttempts)
}

// rotateCredential performs the rotation and vault update. Shared by the manual
// endpoint and reconciliation remediation.
func (s *Server) rotateCredential(ctx context.Context, cred *store.Credential, target *store.Target) (time.Time, error) {
	// A shared account rotates where it lives, whoever asked (PAMv2's Phase
	// 18): through any attachment, the change is made once, at its home.
	if cred.SharedAccountID != nil {
		home, homeTarget, err := s.rotationAtHome(ctx, cred, target)
		if err != nil {
			return time.Time{}, err
		}
		cred, target = home, homeTarget
	}
	// A credential that shares its secret with a group (Phase 315) is rotated
	// with the group, whoever asked: rotating it alone would leave the group
	// disagreeing.
	if g, err := s.groupOf(ctx, cred.ID); err != nil {
		return time.Time{}, err
	} else if g != nil {
		return s.rotateGroup(ctx, g, cred.ID)
	}
	rotator, ok := s.rotators[target.Protocol]
	if !ok {
		return time.Time{}, fmt.Errorf("%w: no rotator for protocol %q", ErrUnsupported, target.Protocol)
	}
	// Before the secret is opened, and so before pre-validation logs in to the
	// hosts that depend on it: rotate_started below marks the change itself.
	if err := s.recordUse(ctx, actorFrom(ctx), cred, target.Name, "rotate"); err != nil {
		return time.Time{}, err
	}
	oldSecret, err := s.vault.Decrypt(ctx, cred.SecretEnc, store.SecretAAD(cred))
	if err != nil {
		return time.Time{}, fmt.Errorf("vault decrypt failed")
	}

	// Pre-validation (Phase 292): every declared consumer is checked while the
	// old secret is still the valid one. A consumer that cannot be reached, is
	// not there, or could not be updated stops the rotation here — before the
	// target is touched — instead of being discovered after the password has
	// already changed underneath it.
	if s.rotatePrevalidate {
		if err := s.prevalidateDependencies(ctx, cred, target, oldSecret); err != nil {
			return time.Time{}, err
		}
	}

	// Record the attempt before the external password change, so a crash between
	// changing the target and persisting the new secret leaves a rotate_started
	// with no matching rotate/rotate_failed — a detectable trail on every path.
	// Durably: a rotation uses the vaulted secret to change a privileged account,
	// so when the record cannot be written the target is left untouched.
	if err := s.auditAs(ctx, actorFrom(ctx), "credential.rotate_started",
		fmt.Sprintf("credential:%d target:%s", cred.ID, target.Name)); err != nil {
		return time.Time{}, errAuditUnavailable
	}

	// Generate the new secret and apply it on the target. Passwords use the
	// Rotator; ssh_key credentials install a fresh keypair via a KeyRotator.
	var newSecret string
	switch cred.SecretType {
	case "password":
		newSecret, err = s.generateUnusedPassword(ctx, cred.ID)
		if err != nil {
			return time.Time{}, err
		}
		if err := rotator.Rotate(ctx, *target, cred.Username, oldSecret, newSecret); err != nil {
			return time.Time{}, err
		}
		if s.passwordHistoryCount > 0 {
			// Best-effort: the target's password is already changed and the vault
			// is about to be updated below, so a history-write failure must not
			// fail an otherwise-successful rotation. It only degrades the NEXT
			// rotation's reuse check, not this one's correctness.
			if herr := s.store.RecordPasswordHistory(ctx, cred.ID, hashHex(newSecret), time.Now(), s.passwordHistoryCount); herr != nil {
				s.log.Warn("recording password history failed", "credential", cred.ID, "err", herr)
			}
		}
	case "ssh_key":
		kr, ok := rotator.(rotate.KeyRotator)
		if !ok {
			return time.Time{}, fmt.Errorf("%w: key rotation not supported for protocol %q", ErrUnsupported, target.Protocol)
		}
		newSecret, err = rotate.GenerateSSHKey()
		if err != nil {
			return time.Time{}, fmt.Errorf("ssh key generation failed")
		}
		if err := kr.RotateKey(ctx, *target, cred.Username, oldSecret, newSecret); err != nil {
			return time.Time{}, err
		}
	default:
		return time.Time{}, fmt.Errorf("%w: unknown secret type %q", ErrUnsupported, cred.SecretType)
	}

	// The target's secret is now changed. Persist the new secret with a context
	// detached from cancellation: a client disconnect or graceful shutdown here
	// must not lose the new secret, which would lock PAM out of the target.
	pctx := context.WithoutCancel(ctx)
	// From here the target's secret is already changed; a persist failure orphans
	// the account (the vault still holds the now-invalid old secret). We can't undo
	// the external change without the new secret, so make the orphan LOUD and
	// actionable rather than a silent lockout.
	orphan := func(reason string, cause error) {
		s.audit(pctx, "credential.rotate_orphaned",
			fmt.Sprintf("credential:%d target:%s reason:%s ACTION:target password was changed but NOT vaulted — recover manually", cred.ID, target.Name, reason))
		s.log.Error("CREDENTIAL ORPHANED: target secret rotated but not persisted", "credential", cred.ID, "target", target.Name, "reason", reason, "err", cause)
	}
	enc, err := s.vault.Encrypt(pctx, newSecret, store.SecretAAD(cred))
	if err != nil {
		orphan("vault-encrypt-failed", err)
		return time.Time{}, fmt.Errorf("re-encrypt after rotation failed: %w", err)
	}
	now := time.Now().UTC()
	if err := s.store.RotateCredentialSecret(pctx, cred.ID, enc, now); err != nil {
		orphan("persist-failed", err)
		return time.Time{}, fmt.Errorf("persist rotated secret failed: %w", err)
	}
	// The secret just replaced is kept as a version (Phase 302,
	// PAM_SECRET_VERSIONS), so this rotation can be undone from the vault if
	// the target turns out not to have taken the new one.
	s.keepSecretVersion(pctx, cred, cred.SecretEnc, "rotate")
	// Propagate the new secret to declared consumers (Windows Services / Scheduled
	// Tasks / IIS App Pools) so the rotation does not break production (Phase 17).
	// A propagation failure does not fail the (already-persisted) rotation; each
	// consumer is audited so a stale consumer is visible and actionable.
	s.propagateDependencies(pctx, cred, newSecret)
	return now, nil
}

// propagateDependencies updates each of a credential's declared consumers with
// the new secret over WinRM. It never fails the rotation; failures are audited.
func (s *Server) propagateDependencies(ctx context.Context, cred *store.Credential, newSecret string) {
	deps, err := s.store.ListCredentialDependencies(ctx, cred.ID)
	if err != nil || len(deps) == 0 {
		return
	}
	if s.winrm == nil {
		s.audit(ctx, "credential.dependency_failed",
			fmt.Sprintf("credential:%d reason:winrm-not-configured deps:%d", cred.ID, len(deps)))
		return
	}
	for _, d := range deps {
		// Reject an unusable host before anything else — it is interpolated
		// nowhere, but an unvalidated one means the row was not written through
		// the API and should not be acted on.
		if !validDependencyHost.MatchString(d.Host) {
			s.audit(ctx, "credential.dependency_failed",
				fmt.Sprintf("credential:%d %s:%q reason:invalid-host", cred.ID, d.Kind, d.Host))
			continue
		}
		cmd, ok := dependencyCommand(d, newSecret)
		if !ok {
			// Either an unknown kind or a name that cannot safely reach a command
			// line. Both are refusals, and the name is quoted so the audit entry
			// itself cannot be forged by the value that caused the refusal.
			s.audit(ctx, "credential.dependency_failed",
				fmt.Sprintf("credential:%d %s:%q@%s reason:unusable-kind-or-name", cred.ID, d.Kind, d.Name, d.Host))
			continue
		}
		// Command control applies here too (Phase 38's principle: every path where
		// a discrete command is visible obeys one policy). Rotation runs
		// unattended, so the actor is the system.
		if err := s.guardCommand(ctx, actorFrom(ctx), d.Host, "dependency", cmd); err != nil {
			continue // guardCommand already audited command.blocked
		}
		port := d.Port
		if port == 0 {
			port = 5985
		}
		// Who PAMv1 connects AS to make this change (Phase 61). A declared
		// management credential is used when there is one; otherwise this falls
		// back to the rotated account, which is what it always did.
		user, secret, via, cerr := s.dependencyLogin(ctx, cred, newSecret, d)
		if cerr != nil {
			s.audit(ctx, "credential.dependency_failed",
				fmt.Sprintf("credential:%d %s:%s@%s reason:%v", cred.ID, d.Kind, d.Name, d.Host, cerr))
			continue
		}
		res, err := s.winrm.Run(ctx, d.Host, port, user, secret, cmd)
		if err != nil {
			s.audit(ctx, "credential.dependency_failed",
				fmt.Sprintf("credential:%d %s:%s@%s managed_via:%s error:%v", cred.ID, d.Kind, d.Name, d.Host, via, err))
			continue
		}
		// The runner reports only transport and authentication failures as an
		// error; a command that ran and REFUSED comes back as an exit code.
		// Until Phase 292 that code was discarded, so `sc.exe config` answering
		// 1060 (no such service) was audited as credential.dependency_updated —
		// the trail said the consumer had the new password when it did not.
		// The output is not recorded: sc.exe and schtasks echo their arguments
		// on some failures, and the argument is the new secret.
		if res.ExitCode != 0 {
			s.audit(ctx, "credential.dependency_failed",
				fmt.Sprintf("credential:%d %s:%s@%s managed_via:%s reason:command-exit exit:%d", cred.ID, d.Kind, d.Name, d.Host, via, res.ExitCode))
			continue
		}
		s.audit(ctx, "credential.dependency_updated",
			fmt.Sprintf("credential:%d %s:%s@%s managed_via:%s", cred.ID, d.Kind, d.Name, d.Host, via))
	}
}

// prevalidationPlaceholder stands in for the not-yet-generated secret when the
// update command is dry-checked against command control. It is a fixed,
// harmless token, so a deny or allow pattern is matched against the command's
// real shape without a real secret having to exist yet.
const prevalidationPlaceholder = "PAMv2-prevalidation-placeholder"

// prevalidateDependencies checks every declared consumer of cred BEFORE the
// rotation changes anything (Phase 292, PAM_ROTATE_PREVALIDATE), and returns
// an ErrPrevalidation naming each consumer that failed. Nil means every
// consumer passed, or there are none.
//
// The gap it closes: propagation (Phase 17) runs AFTER the target's password
// has changed and the new secret is vaulted, and by design never fails the
// rotation. So an unreachable host, a renamed service or a management
// credential that no longer logs on was discovered at the one moment it could
// no longer be acted on — the consumer was already holding a dead password,
// and the next service restart or task run was an outage.
//
// What "validated" means, per consumer, in the order propagation would hit it:
// the host and name are usable; the update command would not be refused by
// command control; the account that will make the change can be resolved; and a
// READ-ONLY query for the consumer, run over WinRM as that account, connects,
// authenticates and finds it.
//
// Two things it deliberately does not claim. It is a check, not a lock: a host
// can still fail between this and the update, which is why propagation keeps
// auditing each consumer on its own. And for a consumer managed by the rotated
// account itself, the probe logs on with the CURRENT secret — the new one does
// not exist yet — so it proves the account can manage that host, not that the
// host will accept the password about to be set.
//
// Fails CLOSED: if the dependency list cannot be read, the rotation is refused,
// because "could not check" is not "checked".
func (s *Server) prevalidateDependencies(ctx context.Context, cred *store.Credential, target *store.Target, oldSecret string) error {
	deps, err := s.store.ListCredentialDependencies(ctx, cred.ID)
	if err != nil {
		s.audit(ctx, "credential.rotate_prevalidation_failed",
			fmt.Sprintf("credential:%d target:%s reason:dependency-list-unavailable", cred.ID, target.Name))
		return fmt.Errorf("%w: the dependency list could not be read", ErrPrevalidation)
	}
	if len(deps) == 0 {
		return nil
	}
	var failed []string
	for _, d := range deps {
		if reason := s.prevalidateDependency(ctx, cred, oldSecret, d); reason != "" {
			// %q on the two operator-supplied values: a failure here may be
			// precisely that one of them is malformed, and a malformed value
			// must not be able to forge a second field in the audit row.
			failed = append(failed, fmt.Sprintf("%s:%q@%q reason:%s", d.Kind, d.Name, d.Host, reason))
		}
	}
	if len(failed) > 0 {
		s.audit(ctx, "credential.rotate_prevalidation_failed",
			fmt.Sprintf("credential:%d target:%s checked:%d failed:%d %s",
				cred.ID, target.Name, len(deps), len(failed), strings.Join(failed, " ")))
		s.log.Warn("rotation refused by pre-validation", "credential", cred.ID, "target", target.Name, "failed", len(failed), "checked", len(deps))
		return fmt.Errorf("%w: %d of %d dependent(s) not ready, nothing was changed: %s",
			ErrPrevalidation, len(failed), len(deps), strings.Join(failed, "; "))
	}
	s.audit(ctx, "credential.rotate_prevalidated",
		fmt.Sprintf("credential:%d target:%s checked:%d", cred.ID, target.Name, len(deps)))
	return nil
}

// prevalidateDependency checks one consumer and returns "" when it is ready, or
// a short reason token otherwise. The reason never contains a secret or the
// command's output.
func (s *Server) prevalidateDependency(ctx context.Context, cred *store.Credential, oldSecret string, d store.CredentialDependency) string {
	if s.winrm == nil {
		return "winrm-not-configured"
	}
	if !validDependencyHost.MatchString(d.Host) {
		return "invalid-host"
	}
	update, ok := dependencyCommand(d, prevalidationPlaceholder)
	if !ok {
		return "unusable-kind-or-name"
	}
	probe, ok := dependencyProbeCommand(d)
	if !ok {
		return "unusable-kind-or-name"
	}
	// Dry-run the UPDATE against the deployment's command control, without the
	// audit row a real refusal writes: nothing was attempted. A deny pattern
	// that matches `sc.exe config`, or an allow list that omits it, would
	// otherwise refuse every propagation after every rotation.
	if _, blocked := cmdguard.Check(s.cmdGuard, s.cmdAllowGuard, update); blocked {
		return "update-blocked-by-command-control"
	}
	// The probe is a real command on a real host, so it goes through the real
	// gate — audited if refused, like any other.
	if err := s.guardCommand(ctx, actorFrom(ctx), d.Host, "dependency", probe); err != nil {
		return "probe-blocked-by-command-control"
	}
	user, secret, _, err := s.dependencyLogin(ctx, cred, oldSecret, d)
	if err != nil {
		return err.Error()
	}
	port := d.Port
	if port == 0 {
		port = 5985
	}
	res, err := s.winrm.Run(ctx, d.Host, port, user, secret, probe)
	if err != nil {
		// The transport error is logged, not audited verbatim: it can carry
		// whatever the remote end chose to say.
		s.log.Warn("dependency pre-validation probe failed", "credential", cred.ID, "kind", d.Kind, "host", d.Host, "err", err)
		return "unreachable-or-login-refused"
	}
	if res.ExitCode != 0 {
		return fmt.Sprintf("consumer-not-found exit:%d", res.ExitCode)
	}
	return ""
}

// dependencyProbeCommand builds the read-only query that proves a consumer
// exists and is manageable by the account asking: each tool exits non-zero for
// a name it does not know. It changes nothing on the host and carries no
// secret. The name is validated exactly as dependencyCommand validates it, for
// the same reason — it reaches a command line.
func dependencyProbeCommand(d store.CredentialDependency) (string, bool) {
	if !validDependencyName.MatchString(d.Name) {
		return "", false
	}
	switch d.Kind {
	case "windows_service":
		return fmt.Sprintf(`sc.exe qc "%s"`, d.Name), true
	case "scheduled_task":
		return fmt.Sprintf(`schtasks /Query /TN "%s"`, d.Name), true
	case "iis_apppool":
		return fmt.Sprintf(`%%windir%%\system32\inetsrv\appcmd.exe list apppool "%s"`, d.Name), true
	}
	return "", false
}

// errManagementCredential describes why a declared management credential could
// not be used. It is deliberately a plain sentence: it goes straight into the
// audit trail, where an operator reads it without the code in front of them.
type errManagementCredential string

// Error renders the reason.
func (e errManagementCredential) Error() string { return string(e) }

// dependencyLogin resolves the account PAMv1 authenticates to the consumer's
// host with, returning its username, its plaintext secret, and a short label
// for the audit trail (never the secret itself).
//
// Before Phase 61 this was always the rotated account with its brand-new
// password, which asked the wrong account for the wrong rights: reconfiguring a
// service, scheduled task or app pool needs remote management and local
// administrator rights on that host, exactly what a service account should not
// have — and a hardened one often cannot log on remotely at all, so propagation
// failed precisely where it mattered. A dependency may now name a management
// credential instead.
//
// FAIL CLOSED on a broken reference. If a management credential was declared
// and cannot be resolved, this refuses rather than quietly falling back to the
// rotated account: the operator chose to stop using that account for this, and
// silently resuming it would undo the decision at the least visible moment.
func (s *Server) dependencyLogin(ctx context.Context, cred *store.Credential, newSecret string, d store.CredentialDependency) (user, secret, via string, err error) {
	if d.ManagementCredentialID == 0 {
		return cred.Username, newSecret, "self", nil
	}
	mc, gerr := s.store.GetCredential(ctx, d.ManagementCredentialID)
	if gerr != nil || mc == nil {
		return "", "", "", errManagementCredential(fmt.Sprintf("management-credential-missing id:%d", d.ManagementCredentialID))
	}
	if mc.SecretEnc == "" {
		// A Zero Standing Privilege credential holds no secret to present over
		// WinRM; naming one here is a configuration error, not a runtime hiccup.
		return "", "", "", errManagementCredential(fmt.Sprintf("management-credential-has-no-secret id:%d", mc.ID))
	}
	// Re-checked here, not only at declaration (Phase 61a), for the same reason
	// the dependency's name is: this is the last point before the value leaves
	// PAMv1, and a row could predate the rule or have been written straight into
	// the database. An SSH private key handed to WinRM as a password authenticates
	// nothing and discloses everything, so it never leaves.
	if mc.SecretType != "" && mc.SecretType != "password" {
		return "", "", "", errManagementCredential(fmt.Sprintf("management-credential-not-a-password id:%d type:%s", mc.ID, mc.SecretType))
	}
	// A second credential is about to be used, on a host that is not its own
	// target: that is its own row, or it does not happen.
	if rerr := s.recordUse(ctx, actorFrom(ctx), mc, auditField(d.Host, 128), "dependency"); rerr != nil {
		return "", "", "", errManagementCredential(fmt.Sprintf("management-credential-use-not-recorded id:%d", mc.ID))
	}
	plain, derr := s.vault.Decrypt(ctx, mc.SecretEnc, store.SecretAAD(mc))
	if derr != nil {
		return "", "", "", errManagementCredential(fmt.Sprintf("management-credential-undecryptable id:%d", mc.ID))
	}
	return mc.Username, plain, fmt.Sprintf("credential:%d", mc.ID), nil
}

// dependencyCommand builds the WinRM command that updates a consumer's stored
// password. The new secret is injected into the command (never audited or
// recorded), consistent with how rotation sets the account password itself.
//
// The name is re-validated here, not only at creation: this function is the last
// point before the value reaches a command line, and a row could predate the
// validation rule or have been written straight into the database. An
// unacceptable name makes this return ok=false (Go functions return several
// values at once; here it is "the command" plus "was it usable"), which the
// caller audits and skips — the consumer simply does not get updated, which is
// the safe failure.
func dependencyCommand(d store.CredentialDependency, newSecret string) (string, bool) {
	if !validDependencyName.MatchString(d.Name) {
		return "", false
	}
	switch d.Kind {
	case "windows_service":
		return fmt.Sprintf(`sc.exe config "%s" password= "%s"`, d.Name, newSecret), true
	case "scheduled_task":
		return fmt.Sprintf(`schtasks /Change /TN "%s" /RP "%s"`, d.Name, newSecret), true
	case "iis_apppool":
		return fmt.Sprintf(`%%windir%%\system32\inetsrv\appcmd.exe set apppool "%s" -processModel.password:"%s"`, d.Name, newSecret), true
	}
	return "", false
}

// --- credential checkout / check-in (exclusive time-boxed lease) ---

type checkoutIn struct {
	Reason string `json:"reason"`
}

// checkoutCredential grants an exclusive, time-boxed lease on a credential and
// returns the secret to the holder. Only one holder may have a credential
// checked out at a time. On check-in the credential is rotated, so the password
// the holder saw can no longer be used. Honors the reveal-disabled policy
// (break-glass excepted), since a checkout reveals the secret.
func (s *Server) checkoutCredential(w http.ResponseWriter, r *http.Request) {
	if s.rt().revealDisabled && !principalFrom(r.Context()).BreakGlass {
		s.audit(r.Context(), "credential.checkout_denied", "reason:reveal-disabled-by-policy")
		writeError(w, http.StatusForbidden, "credential checkout is disabled by policy; connect through the proxy")
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	cred, target, ok := s.loadCredentialTarget(w, r, id)
	if !ok {
		return
	}
	// Checkout is a credential-access path: enforce the same per-target grants and
	// approval gate as connecting/reveal.
	if !s.gateSecretDelivery(w, r, target, &cred.ID, cred.Username, "credential.checkout", auth.ActionRetrieve) {
		return
	}
	// A Zero Standing Privilege credential has no stored secret to lease. Refuse
	// before creating a lease (which we'd then have to roll back after a decrypt of
	// the empty SecretEnc failed, emitting a misleading credential.decrypt_failed).
	if cred.IsZSP() {
		writeError(w, http.StatusUnprocessableEntity, "this credential has no stored secret (zero standing privilege); connect through the proxy")
		return
	}
	// A checkout hands the secret to its holder and rotates it at check-in.
	// A TOTP seed is never handed out and cannot be rotated from here (Phase 298).
	if cred.YieldsCodes() {
		writeError(w, http.StatusUnprocessableEntity, "a TOTP credential yields codes, never its seed; POST /api/credentials/{id}/totp")
		return
	}
	// Nor a minting token (PAMv2's Phase 31).
	if cred.MintsTokens() {
		writeError(w, http.StatusUnprocessableEntity, "a k8s_token_request credential mints session tokens through the gateway and is never handed out")
		return
	}
	var in checkoutIn
	if r.ContentLength != 0 {
		if !readJSON(w, r, &in) {
			return
		}
	}
	s.underLease(w, r, cred.ID, func() { s.issueLease(w, r, cred, target, in) })
}

// issueLease is the part of a checkout that changes things: it invalidates an
// expired lease if there is one, creates the new lease, and hands over the
// secret. It runs under the credential's lease lock (underLease): see returnLease.
func (s *Server) issueLease(w http.ResponseWriter, r *http.Request, cred *store.Credential, target *store.Target, in checkoutIn) {
	now := time.Now()
	// If a previous lease on this credential expired without a check-in, rotate the
	// secret its holder saw before issuing a new lease. The store auto-closes an
	// expired lease on the next checkout, so without this a re-checkout that beats
	// the periodic sweep would hand out (and then skip rotating) the prior holder's
	// still-valid secret.
	if rotated, ierr := s.invalidateExpiredCheckoutFor(r.Context(), cred.ID, now); ierr != nil {
		s.audit(r.Context(), "credential.checkout_denied",
			fmt.Sprintf("credential:%d reason:expired-lease-not-invalidated", cred.ID))
		writeError(w, http.StatusServiceUnavailable, "a previous lease on this credential could not be invalidated; try again")
		return
	} else if rotated {
		// Rotation replaced the vaulted secret; re-fetch so the new holder is handed
		// the fresh secret, not the one the expired holder saw.
		fresh, gerr := s.store.GetCredential(r.Context(), cred.ID)
		if gerr != nil {
			storeError(w, gerr)
			return
		}
		cred = fresh
	}
	co := store.Checkout{
		CredentialID: cred.ID, TargetID: target.ID, Holder: actorFrom(r.Context()),
		Reason: in.Reason, ExpiresAt: now.Add(s.rt().checkoutTTL).UTC(),
	}
	if err := s.store.CreateCheckout(r.Context(), &co, now); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "credential is already checked out")
			return
		}
		storeError(w, err)
		return
	}
	secret, err := s.doubleLockReveal(r, cred, "checkout")
	if err != nil {
		// The lease was created but the secret can't be revealed — roll it back so
		// the credential isn't blocked from checkout for the whole TTL.
		_ = s.store.CheckinCheckout(r.Context(), co.ID, time.Now())
		writeDoubleLockError(w, err)
		return
	}
	// Fail closed: the checkout must be durably audited before the secret leaves.
	// Roll the lease back if the audit can't be persisted, so the credential isn't
	// blocked for the whole TTL by a failed (and therefore denied) checkout.
	if !s.mustAudit(w, r.Context(), "credential.checkout",
		fmt.Sprintf("checkout:%d credential:%d target:%s until:%s", co.ID, cred.ID, target.Name, co.ExpiresAt.Format(time.RFC3339))) {
		_ = s.store.CheckinCheckout(r.Context(), co.ID, time.Now())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"checkout_id": co.ID, "credential_id": cred.ID, "target": target.Name,
		"username": cred.Username, "secret": secret, "expires_at": co.ExpiresAt,
		"note": "Returned automatically on check-in, which rotates this secret.",
	})
}

// checkoutExtendIn is POST /api/credentials/{id}/checkout/extend's body: how
// many more minutes the caller wants the active lease to run.
type checkoutExtendIn struct {
	Minutes int `json:"minutes"`
}

// extendCheckout pushes an active checkout's expiry out by Minutes, capped so
// the lease's TOTAL duration (from CheckedOutAt) never exceeds
// PAM_CHECKOUT_MAX_EXTEND_MIN (Phase 120) — extension prolongs a lease
// already granted, it does not re-grant one, so only the holder (or an admin)
// may call it, matching checkinCredential's own ownership rule exactly.
func (s *Server) extendCheckout(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	cred, _, ok := s.loadCredentialTarget(w, r, id)
	if !ok {
		return
	}
	now := time.Now()
	co, err := s.store.GetActiveCheckout(r.Context(), cred.ID, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusConflict, "credential is not checked out")
			return
		}
		storeError(w, err)
		return
	}
	p := principalFrom(r.Context())
	if !auth.SamePerson(co.Holder, actorFrom(r.Context())) && !p.IsAdmin() {
		s.audit(r.Context(), "credential.checkout_extend_denied", fmt.Sprintf("checkout:%d holder:%s reason:not-holder", co.ID, co.Holder))
		writeError(w, http.StatusForbidden, "only the checkout holder may extend this lease")
		return
	}
	var in checkoutExtendIn
	if !readJSON(w, r, &in) {
		return
	}
	if in.Minutes <= 0 {
		writeError(w, http.StatusUnprocessableEntity, "minutes must be positive")
		return
	}
	newExpiresAt := now.Add(time.Duration(in.Minutes) * time.Minute).UTC()
	if total := newExpiresAt.Sub(co.CheckedOutAt); total > s.checkoutMaxExtend {
		writeError(w, http.StatusUnprocessableEntity,
			fmt.Sprintf("extension would run the checkout %s from check-out; the maximum is %s", total.Round(time.Minute), s.checkoutMaxExtend))
		return
	}
	if err := s.store.ExtendCheckout(r.Context(), co.ID, newExpiresAt, now); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "credential.checkout_extended",
		fmt.Sprintf("checkout:%d credential:%d until:%s", co.ID, cred.ID, newExpiresAt.Format(time.RFC3339)))
	writeJSON(w, http.StatusOK, map[string]any{"checkout_id": co.ID, "credential_id": cred.ID, "expires_at": newExpiresAt})
}

// checkinCredential ends a checkout and rotates the credential so the revealed
// secret is invalidated. If rotation is unsupported/fails the check-in still
// succeeds but the response flags that the secret was not rotated.
func (s *Server) checkinCredential(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	cred, target, ok := s.loadCredentialTarget(w, r, id)
	if !ok {
		return
	}
	co, err := s.store.GetActiveCheckout(r.Context(), cred.ID, time.Now())
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusConflict, "credential is not checked out")
			return
		}
		storeError(w, err)
		return
	}
	// Only the lease holder (or an admin / break-glass) may check a credential back
	// in — otherwise another reveal-capable user could force-close and rotate an
	// active lease out from under its holder.
	p := principalFrom(r.Context())
	if !auth.SamePerson(co.Holder, actorFrom(r.Context())) && !p.IsAdmin() {
		s.audit(r.Context(), "credential.checkin_denied", fmt.Sprintf("checkout:%d holder:%s reason:not-holder", co.ID, co.Holder))
		writeError(w, http.StatusForbidden, "only the checkout holder may check this credential in")
		return
	}
	s.underLease(w, r, cred.ID, func() { s.returnLease(w, r, cred, target, co) })
}

// returnLease is the part of a check-in that changes things: it claims the
// lease, rotates the secret its holder saw, and answers. It runs under the
// credential's lease lock (underLease), so a checkout that arrives while the
// rotation is still running is told to try again instead of being handed the
// secret that is about to die, or, if the rotation fails, the one its previous
// holder still knows.
func (s *Server) returnLease(w http.ResponseWriter, r *http.Request, cred *store.Credential, target *store.Target, co *store.Checkout) {
	// Closing the lease is the claim to rotate its secret (see invalidateCheckout):
	// a second check-in, or the sweep, finds it returned and stands aside.
	if err := s.store.CheckinCheckout(r.Context(), co.ID, time.Now()); err != nil {
		storeError(w, err)
		return
	}
	rotated := true
	rotateNote := "secret rotated on check-in"
	_, rerr := s.rotateCredential(store.WithRotationCause(r.Context(), store.RotationCauseCheckIn), cred, target)
	switch {
	case rerr == nil:
	case errors.Is(rerr, ErrUnsupported):
		// Nothing can rotate this credential, so keeping the lease could never
		// end it: it is returned, and the answer says the secret was not rotated.
		rotated = false
		rotateNote = "WARNING: secret was NOT rotated on check-in (" + rerr.Error() + ") — rotate it manually"
	default:
		// The secret the holder saw still works. A lease reported as returned
		// would let the credential be checked out by someone else with that same
		// secret, so the lease stays open: the holder can check in again, and at
		// expiry the sweep retries the rotation until it succeeds.
		lease := s.keepLeaseOpen(r.Context(), co.ID)
		s.audit(r.Context(), "credential.checkin_rotate_failed",
			fmt.Sprintf("credential:%d checkout:%d lease:%s error:%v", cred.ID, co.ID, lease, rerr))
		msg := "check-in refused: the secret could not be rotated (" + rerr.Error() + "), so the lease stays open; check in again, or it is retried when the lease expires"
		if lease != "kept-open" {
			msg = "the secret was NOT rotated on check-in (" + rerr.Error() + ") and the lease could not be kept open — rotate the credential by hand"
		}
		writeError(w, rotateFailureStatus(rerr), msg)
		return
	}
	s.audit(r.Context(), "credential.checkin", fmt.Sprintf("checkout:%d credential:%d target:%s", co.ID, cred.ID, target.Name))
	if rotated {
		s.audit(r.Context(), "credential.rotate", fmt.Sprintf("credential:%d target:%s reason:checkin", cred.ID, target.Name))
	} else {
		s.audit(r.Context(), "credential.checkin_rotate_failed",
			fmt.Sprintf("credential:%d checkout:%d lease:closed error:%v", cred.ID, co.ID, rerr))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"checkout_id": co.ID, "credential_id": cred.ID, "returned": true,
		"rotated": rotated, "note": rotateNote,
	})
}

// listCheckouts reports a page of checkouts (activeOnly via ?active=true;
// ?limit=&after= cursor).
func (s *Server) listCheckouts(w http.ResponseWriter, r *http.Request) {
	activeOnly := r.URL.Query().Get("active") == "true"
	limit, after := listWindow(r)
	cos, err := s.store.ListCheckouts(r.Context(), activeOnly, time.Now(), limit, after)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cos)
}

// --- account reconciliation (out-of-sync detection & remediation) ---

type reconcileResult struct {
	CredentialID int64  `json:"credential_id"`
	TargetID     int64  `json:"target_id"`
	Target       string `json:"target"`
	Username     string `json:"username"`
	// Status is in_sync, out_of_sync (the target refused the vaulted secret),
	// unverified (the check could not be made, which says nothing about the
	// secret), unsupported, or refused (PAMv2 did not use the credential).
	Status     string `json:"status"`
	Detail     string `json:"detail,omitempty"`
	Remediated bool   `json:"remediated,omitempty"`
}

// reconcileCredentialHandler checks whether one credential's vaulted secret still
// authenticates to its target. With ?remediate=true, an out-of-sync password
// credential is reset to a fresh PAM-managed secret (rotation); one that could
// not be checked is not.
func (s *Server) reconcileCredentialHandler(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	cred, target, ok := s.loadCredentialTarget(w, r, id)
	if !ok {
		return
	}
	// Same gate as rotation: with ?remediate=true this path is one, so it asks
	// for everything a rotation would change, which for a shared account is its
	// home and not only the target named (finding FW). An account with nowhere
	// to rotate is still checked, and the answer says why it was not reset.
	remediate := r.URL.Query().Get("remediate") == "true"
	changed := []heldAccount{{target, &cred.ID, cred.Username}}
	if remediate {
		var err error
		if changed, err = s.changedByRotation(r.Context(), cred, target); err != nil && !errors.Is(err, ErrUnsupported) {
			storeError(w, err)
			return
		}
	}
	if !s.gateEach(w, r, changed, "credential.reconcile") {
		return
	}
	res := s.reconcileOne(r.Context(), cred, target, remediate)
	writeJSON(w, http.StatusOK, res)
}

// reconcileAllHandler reconciles every credential and reports drift. It is a
// read-only scan (no remediation) so it is safe to run on a schedule.
func (s *Server) reconcileAllHandler(w http.ResponseWriter, r *http.Request) {
	creds, err := s.store.ListCredentials(r.Context(), 0, 0, 0)
	if err != nil {
		storeError(w, err)
		return
	}
	results := make([]reconcileResult, 0, len(creds))
	var drift, unverified int
	for i := range creds {
		cred := &creds[i]
		target, terr := s.store.GetTarget(r.Context(), cred.TargetID)
		if terr != nil {
			continue
		}
		res := s.reconcileOne(r.Context(), cred, target, false)
		switch res.Status {
		case "out_of_sync":
			drift++
		case "unverified":
			unverified++
		}
		results = append(results, res)
	}
	s.audit(r.Context(), "credential.reconcile_scan", fmt.Sprintf("checked:%d out_of_sync:%d unverified:%d", len(results), drift, unverified))
	writeJSON(w, http.StatusOK, map[string]any{
		"checked": len(results), "out_of_sync": drift, "unverified": unverified, "results": results,
	})
}

// reconcileOne verifies a single credential and, when asked and drifted,
// remediates by rotating to a PAM-managed secret. Every check is audited. Only
// a login the target refused is drift: a host that is off or a check that
// timed out is "unverified", and never a reason to reset a password that may
// be right (finding FT).
func (s *Server) reconcileOne(ctx context.Context, cred *store.Credential, target *store.Target, remediate bool) reconcileResult {
	res := reconcileResult{
		CredentialID: cred.ID, TargetID: target.ID, Target: target.Name, Username: cred.Username,
	}
	// A Zero Standing Privilege credential holds no stored secret — there is
	// nothing to reconcile (each certificate is minted JIT and already expired).
	if cred.IsZSP() {
		res.Status = "unsupported"
		res.Detail = "zero standing privilege (no stored secret to reconcile)"
		return res
	}
	verifier, ok := s.verifiers[target.Protocol]
	if !ok {
		res.Status = "unsupported"
		res.Detail = "no verifier for protocol " + target.Protocol
		return res
	}
	// Verifying logs in to the target with the vaulted secret, so the attempt is
	// recorded durably BEFORE the secret is opened; when it cannot be, nothing is
	// opened and the credential is reported "refused", not "out_of_sync".
	if aerr := s.recordUse(ctx, actorFrom(ctx), cred, target.Name, "reconcile"); aerr != nil {
		res.Status = "refused"
		res.Detail = "audit log unavailable; the credential was not used"
		return res
	}
	secret, err := s.vault.Decrypt(ctx, cred.SecretEnc, store.SecretAAD(cred))
	if err != nil {
		res.Status = "out_of_sync"
		res.Detail = "vault decrypt failed"
		s.audit(ctx, "credential.reconcile", fmt.Sprintf("credential:%d target:%s status:out_of_sync detail:vault", cred.ID, target.Name))
		return res
	}
	if verr := verifier.Verify(ctx, *target, cred.Username, secret); verr != nil {
		res.Status = "out_of_sync"
		if !errors.Is(verr, rotate.ErrLoginRefused) {
			res.Status = "unverified"
		}
		res.Detail = verr.Error()
		s.audit(ctx, "credential.reconcile", fmt.Sprintf("credential:%d target:%s status:%s", cred.ID, target.Name, res.Status))
		if remediate && res.Status == "unverified" {
			res.Detail += "; not remediated: nothing shows the password is wrong"
		} else if remediate {
			if _, rerr := s.rotateCredential(store.WithRotationCause(ctx, store.RotationCauseReconcile), cred, target); rerr != nil {
				res.Detail += "; remediation failed: " + rerr.Error()
			} else {
				res.Remediated = true
				res.Detail += "; remediated (rotated to a PAM-managed secret)"
				s.audit(ctx, "credential.remediate", fmt.Sprintf("credential:%d target:%s", cred.ID, target.Name))
			}
		}
		return res
	}
	res.Status = "in_sync"
	if cred.RestoredAt != nil { // it signs in: not a secret that was changed while it was deleted
		if err := s.store.ClearCredentialRestored(ctx, cred.ID); err != nil {
			s.log.Warn("a restored credential was checked, and is still shown as not checked", "credential", cred.ID, "err", err)
		}
	}
	s.audit(ctx, "credential.reconcile", fmt.Sprintf("credential:%d target:%s status:in_sync", cred.ID, target.Name))
	return res
}

// loadCredentialTarget fetches a credential and its target, writing the
// appropriate error response and returning ok=false on failure.
func (s *Server) loadCredentialTarget(w http.ResponseWriter, r *http.Request, id int64) (*store.Credential, *store.Target, bool) {
	cred, err := s.store.GetCredential(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return nil, nil, false
	}
	target, err := s.store.GetTarget(r.Context(), cred.TargetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnprocessableEntity, "credential's target no longer exists")
		} else {
			storeError(w, err)
		}
		return nil, nil, false
	}
	return cred, target, true
}
