package api

// credential_groups.go is Phase 315: shared-secret account groups, after
// Idira's September-October 2026 updates ("rotate shared secrets as account
// groups"). Some accounts hold one password by design — the same local
// administrator on every node of a cluster, a service account replicated
// across hosts — and rotating them one by one leaves them disagreeing in
// between, or for good when one rotation fails. A group rotates them together,
// to one new password, all or nothing.
//
// The rule, wherever a rotation starts: a credential in a group of two or more
// is rotated by rotating its group. The console, check-in, the max-age
// schedule and reconcile all go through rotateCredential, which hands a
// grouped credential to rotateGroup. The AI-agent broker's rotate tool is
// refused instead: its grant covers one credential, not the rest of the group.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
)

// groupMember is one member of a group being rotated, with what the rotation
// needs of it.
type groupMember struct {
	cred    *store.Credential
	target  *store.Target
	rotator rotate.Rotator
	old     string
}

// memberName is how a member is named in an audit row or an error.
func (m groupMember) memberName() string {
	return fmt.Sprintf("%s@%s", m.cred.Username, m.target.Name)
}

// loadGroupMembers resolves a group's members for a rotation and checks the
// preconditions that change nothing: each is a password credential on a target
// PAMv1 can rotate, none is checked out (its holder would be left with a dead
// password), and each one's vaulted secret decrypts.
func (s *Server) loadGroupMembers(ctx context.Context, g *store.CredentialGroup) ([]groupMember, error) {
	now := time.Now()
	out := make([]groupMember, 0, len(g.Members))
	for _, id := range g.Members {
		c, err := s.store.GetCredential(ctx, id)
		if err != nil {
			return nil, err
		}
		t, err := s.store.GetTarget(ctx, c.TargetID)
		if err != nil {
			return nil, err
		}
		if c.SecretType != store.SecretTypePassword {
			return nil, fmt.Errorf("%w: %s@%s is a %s credential; only passwords are shared", ErrUnsupported, c.Username, t.Name, c.SecretType)
		}
		rot, ok := s.rotators[t.Protocol]
		if !ok {
			return nil, fmt.Errorf("%w: no rotator for %s@%s (protocol %q)", ErrUnsupported, c.Username, t.Name, t.Protocol)
		}
		if co, err := s.store.GetActiveCheckout(ctx, c.ID, now); err == nil && co != nil {
			return nil, fmt.Errorf("%w: %s@%s is checked out until %s", ErrPrevalidation, c.Username, t.Name, co.ExpiresAt.UTC().Format(time.RFC3339))
		}
		// Each member's secret is about to be opened, checked against its
		// target and then changed there.
		if err := s.recordUse(ctx, actorFrom(ctx), c, t.Name, "group-rotate"); err != nil {
			return nil, err
		}
		old, err := s.vault.Decrypt(ctx, c.SecretEnc, store.SecretAAD(c))
		if err != nil {
			s.audit(ctx, "credential.decrypt_failed", fmt.Sprintf("credential:%d target:%s op:group-rotate", c.ID, t.Name))
			return nil, fmt.Errorf("vault decrypt failed for %s@%s", c.Username, t.Name)
		}
		out = append(out, groupMember{cred: c, target: t, rotator: rot, old: old})
	}
	return out, nil
}

// groupPassword draws one password outside every member's reuse history.
func (s *Server) groupPassword(ctx context.Context, members []groupMember) (string, error) {
	for attempt := 0; attempt < maxPasswordGenerationAttempts; attempt++ {
		cand, err := s.generateUnusedPassword(ctx, members[0].cred.ID)
		if err != nil {
			return "", err
		}
		reused := false
		for _, m := range members[1:] {
			if s.passwordHistoryCount <= 0 {
				break
			}
			recent, err := s.store.RecentPasswordHashes(ctx, m.cred.ID, s.passwordHistoryCount)
			if err != nil {
				return "", fmt.Errorf("password history lookup failed: %w", err)
			}
			if slices.Contains(recent, hashHex(cand)) {
				reused = true
				break
			}
		}
		if !reused {
			return cand, nil
		}
	}
	return "", fmt.Errorf("could not generate a password outside every member's reuse history")
}

// vaultGroupSecret stores secret as m's current one, as a rotation does:
// history, the vault, the version kept, the consumers updated. Used for every
// member after a group rotation succeeds, and for a member whose rollback
// failed, so the vault holds what the target holds.
func (s *Server) vaultGroupSecret(ctx context.Context, m groupMember, secret, why string) error {
	if s.passwordHistoryCount > 0 {
		if err := s.store.RecordPasswordHistory(ctx, m.cred.ID, hashHex(secret), time.Now(), s.passwordHistoryCount); err != nil {
			s.log.Warn("recording password history failed", "credential", m.cred.ID, "err", err)
		}
	}
	enc, err := s.vault.Encrypt(ctx, secret, store.SecretAAD(m.cred))
	if err == nil {
		err = s.store.RotateCredentialSecret(ctx, m.cred.ID, enc, time.Now().UTC())
	}
	if err != nil {
		s.audit(ctx, "credential.rotate_orphaned",
			fmt.Sprintf("credential:%d target:%s reason:%s ACTION:target password was changed but NOT vaulted — recover manually", m.cred.ID, m.target.Name, why))
		s.log.Error("CREDENTIAL ORPHANED: group member rotated but not persisted", "credential", m.cred.ID, "target", m.target.Name, "err", err)
		return err
	}
	s.keepSecretVersion(ctx, m.cred, m.cred.SecretEnc, "rotate")
	s.propagateDependencies(ctx, m.cred, secret)
	return nil
}

// rotateGroup rotates every member of g to one new password, all or nothing.
//
// Before anything changes: the preconditions of loadGroupMembers, each
// member's consumers when PAM_ROTATE_PREVALIDATE is on, and — where a verifier
// exists — that each member's vaulted password still logs in, because a member
// already out of sync would be rotated from a password that no longer works.
// Then the targets are changed one by one. If one fails, the members already
// changed are rotated back to their old passwords; a member that cannot be put
// back keeps the new password in the vault too, so the vault and its target
// never disagree. Only when every target has taken the new password is it
// vaulted for each.
//
// recordedBy is the member whose caller writes its own credential.rotate row
// (a rotation started from one credential), or 0; every other member gets one
// here, so each rotated credential has exactly one.
func (s *Server) rotateGroup(ctx context.Context, g *store.CredentialGroup, recordedBy int64) (time.Time, error) {
	// Whoever asked, each member rotated because its group did, and its
	// notice says so (PAMv2's Phase 26).
	ctx = store.WithRotationCause(ctx, store.RotationCauseGroup)
	members, err := s.loadGroupMembers(ctx, g)
	if err != nil {
		s.audit(ctx, "credential.group_rotate_refused", fmt.Sprintf("group:%s reason:%s", auditField(g.Name, 128), auditField(err.Error(), 300)))
		return time.Time{}, err
	}
	for _, m := range members {
		if s.rotatePrevalidate {
			if err := s.prevalidateDependencies(ctx, m.cred, m.target, m.old); err != nil {
				return time.Time{}, err
			}
		}
		if v, ok := s.verifiers[m.target.Protocol]; ok {
			if err := v.Verify(ctx, *m.target, m.cred.Username, m.old); err != nil && !errors.Is(err, rotate.ErrLoginRefused) {
				s.audit(ctx, "credential.group_rotate_refused", fmt.Sprintf("group:%s member:%s reason:unverified", auditField(g.Name, 128), m.memberName()))
				return time.Time{}, fmt.Errorf("%w: %s: %v; nothing was changed", ErrPrevalidation, m.memberName(), err)
			} else if err != nil {
				s.audit(ctx, "credential.group_rotate_refused", fmt.Sprintf("group:%s member:%s reason:out-of-sync", auditField(g.Name, 128), m.memberName()))
				return time.Time{}, fmt.Errorf("%w: %s does not log in with the vaulted password; vault the one its target has (POST /api/credentials/{id}/secret), then rotate the group", ErrPrevalidation, m.memberName())
			}
		}
	}
	newSecret, err := s.groupPassword(ctx, members)
	if err != nil {
		return time.Time{}, err
	}
	// Durable, and before any member's password changes (see rotateCredential).
	if err := s.auditAs(ctx, actorFrom(ctx), "credential.group_rotate_started",
		fmt.Sprintf("group:%s members:%d", auditField(g.Name, 128), len(members))); err != nil {
		return time.Time{}, errAuditUnavailable
	}

	pctx := context.WithoutCancel(ctx)
	for i, m := range members {
		if err := m.rotator.Rotate(ctx, *m.target, m.cred.Username, m.old, newSecret); err != nil {
			var back, stuck []string
			for _, d := range members[:i] {
				if rerr := d.rotator.Rotate(pctx, *d.target, d.cred.Username, newSecret, d.old); rerr != nil {
					stuck = append(stuck, d.memberName())
					_ = s.vaultGroupSecret(pctx, d, newSecret, "group-rollback-failed")
					continue
				}
				back = append(back, d.memberName())
			}
			s.audit(pctx, "credential.group_rotate_failed", fmt.Sprintf("group:%s member:%s rolled_back:%d not_rolled_back:%s error:%s",
				auditField(g.Name, 128), m.memberName(), len(back), auditField(strings.Join(stuck, ","), 300), auditField(err.Error(), 200)))
			if len(stuck) > 0 {
				return time.Time{}, fmt.Errorf("%s refused the new password (%v); %d member(s) were put back, and %s could not be, so the vault holds the new password for them — the group now disagrees", m.memberName(), err, len(back), strings.Join(stuck, ", "))
			}
			return time.Time{}, fmt.Errorf("%s refused the new password (%v); the %d member(s) already changed were put back, so the group still shares its old password", m.memberName(), err, len(back))
		}
	}
	now := time.Now().UTC()
	failed := 0
	for _, m := range members {
		if err := s.vaultGroupSecret(pctx, m, newSecret, "persist-failed"); err != nil {
			failed++
			continue
		}
		if m.cred.ID != recordedBy {
			s.audit(pctx, "credential.rotate", fmt.Sprintf("credential:%d target:%s user:%s group:%s", m.cred.ID, m.target.Name, m.cred.Username, auditField(g.Name, 128)))
		}
	}
	s.audit(pctx, "credential.group_rotate", fmt.Sprintf("group:%s members:%d persist_failed:%d", auditField(g.Name, 128), len(members), failed))
	if failed > 0 {
		return time.Time{}, fmt.Errorf("every target took the new password, and %d member(s) could not be vaulted; see credential.rotate_orphaned", failed)
	}
	return now, nil
}

// groupOf returns the group cred is rotated with, or nil when it rotates
// alone: in no group, or the only member of one.
func (s *Server) groupOf(ctx context.Context, credID int64) (*store.CredentialGroup, error) {
	g, err := s.store.CredentialGroupOf(ctx, credID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(g.Members) < 2 {
		return nil, nil
	}
	return g, nil
}

// gateGroup runs the credential gates for every member of g: a rotation
// changes them all, so whoever starts one must be allowed to reach each.
func (s *Server) gateGroup(w http.ResponseWriter, r *http.Request, g *store.CredentialGroup) bool {
	held, err := s.heldByGroup(r.Context(), g)
	if err != nil {
		storeError(w, err)
		return false
	}
	return s.gateEach(w, r, held, "credential.rotate")
}

func (s *Server) heldByGroup(ctx context.Context, g *store.CredentialGroup) ([]heldAccount, error) {
	held := make([]heldAccount, 0, len(g.Members))
	for _, id := range g.Members {
		c, err := s.store.GetCredential(ctx, id)
		if err != nil {
			return nil, err
		}
		t, err := s.store.GetTarget(ctx, c.TargetID)
		if err != nil {
			return nil, err
		}
		held = append(held, heldAccount{t, &c.ID, c.Username})
	}
	return held, nil
}

// --- routes ---

// listCredentialGroups is GET /api/credential-groups.
func (s *Server) listCredentialGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := s.store.ListCredentialGroups(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, gs)
}

// createCredentialGroup is POST /api/credential-groups {"name"}.
func (s *Server) createCredentialGroup(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &in) || !checkName(w, "name", in.Name) {
		return
	}
	g := &store.CredentialGroup{Name: in.Name, CreatedBy: actorFrom(r.Context())}
	if err := s.store.CreateCredentialGroup(r.Context(), g); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "credential.group_create", fmt.Sprintf("group:%d name:%s", g.ID, g.Name))
	writeJSON(w, http.StatusCreated, g)
}

// deleteCredentialGroup is DELETE /api/credential-groups/{id}. The
// credentials stay; they simply rotate alone from now on.
func (s *Server) deleteCredentialGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	g, err := s.store.GetCredentialGroup(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if err := s.store.DeleteCredentialGroup(r.Context(), id); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "credential.group_delete", fmt.Sprintf("group:%d name:%s members:%d", g.ID, g.Name, len(g.Members)))
	w.WriteHeader(http.StatusNoContent)
}

// addCredentialGroupMember is POST /api/credential-groups/{id}/members
// {"credential_id"}: a password credential the caller may reach, in no other
// group.
func (s *Server) addCredentialGroupMember(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in struct {
		CredentialID int64 `json:"credential_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	g, err := s.store.GetCredentialGroup(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	cred, target, ok := s.loadCredentialTarget(w, r, in.CredentialID)
	if !ok {
		return
	}
	if cred.SecretType != store.SecretTypePassword {
		writeError(w, http.StatusUnprocessableEntity, "only password credentials can share a secret")
		return
	}
	if !sharedAccountGate(w, cred, "join a credential group: the account is already one secret") {
		return
	}
	if !s.gateCredentialAccess(w, r, target, &cred.ID, cred.Username, "credential.group_add", auth.ActionReach) {
		return
	}
	if err := s.store.AddCredentialGroupMember(r.Context(), g.ID, cred.ID, actorFrom(r.Context())); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "credential.group_add", fmt.Sprintf("group:%d name:%s credential:%d target:%s user:%s", g.ID, g.Name, cred.ID, target.Name, cred.Username))
	w.WriteHeader(http.StatusNoContent)
}

// removeCredentialGroupMember is DELETE /api/credential-groups/{id}/members/{cid}.
func (s *Server) removeCredentialGroupMember(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	cid, ok := idParamNamed(w, r, "cid")
	if !ok {
		return
	}
	if err := s.store.RemoveCredentialGroupMember(r.Context(), id, cid); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "credential.group_remove", fmt.Sprintf("group:%d credential:%d", id, cid))
	w.WriteHeader(http.StatusNoContent)
}

// rotateCredentialGroup is POST /api/credential-groups/{id}/rotate.
func (s *Server) rotateCredentialGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	g, err := s.store.GetCredentialGroup(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if len(g.Members) == 0 {
		writeError(w, http.StatusUnprocessableEntity, "the group has no members")
		return
	}
	if !s.gateGroup(w, r, g) {
		return
	}
	at, err := s.rotateGroup(r.Context(), g, 0)
	if err != nil {
		writeRotateError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"group": g.Name, "members": len(g.Members), "rotated": true, "rotated_at": at})
}

// rotateFailureStatus is the HTTP status of a failed rotation: a precondition
// the caller can fix (422 or 424), a record that could not be written (503),
// or a target that refused (502). Every route that rotates answers with it, so
// the same failure reads the same wherever it surfaces.
func rotateFailureStatus(err error) int {
	switch {
	case errors.Is(err, ErrUnsupported):
		return http.StatusUnprocessableEntity
	case errors.Is(err, ErrPrevalidation):
		return http.StatusFailedDependency
	case errors.Is(err, errAuditUnavailable):
		return http.StatusServiceUnavailable
	default:
		return http.StatusBadGateway
	}
}

// writeRotateError answers a failed rotation with rotateFailureStatus and a
// message that says whether a target was touched.
func writeRotateError(w http.ResponseWriter, err error) {
	switch status := rotateFailureStatus(err); status {
	case http.StatusUnprocessableEntity, http.StatusFailedDependency:
		writeError(w, status, err.Error())
	case http.StatusServiceUnavailable:
		writeError(w, status, "audit log unavailable; rotation refused, no target was touched")
	default:
		writeError(w, status, "rotation failed: "+err.Error())
	}
}
