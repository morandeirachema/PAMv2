package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/keyscan"
	"github.com/morandeirachema/pamv2/internal/store"
)

// PAMv2's Phase 35: a standing key removed on a finding. Phase 28 finds the
// keys that stand on targets and removes none. With PAM_SSH_KEY_REMOVAL an
// administrator asks to remove one of them, by the scan's key, from one
// account's file (POST /api/standing-ssh-keys/{id}/removal); a second
// administrator approves (POST /api/ssh-key-removals/{id}/approve) or anyone
// of them refuses; and the approval removes exactly the lines of that file
// holding that key, through the target's vaulted login, on record before the
// file changes, then scans the target again to show it gone.
//
// Four eyes always: the one who asked never approves. A key PAMv2 manages (a
// vaulted key on that account, or its own certificate authority) is removed
// by rotating it, never here. No agent route or tool removes a key: an
// agent's reach is its grants, and a key on a target is not one.

// sshKeyRemovalStale is how long an approved removal may go without a result
// before it can be closed as interrupted (a replica that stopped mid-way).
const sshKeyRemovalStale = 10 * time.Minute

// sshKeyRemovalRun bounds one removal: the read, the write and the scan after.
const sshKeyRemovalRun = 3 * time.Minute

func (s *Server) sshKeyRemovalOff(w http.ResponseWriter) bool {
	if s.sshKeyRemoval {
		return false
	}
	writeError(w, http.StatusForbidden, "key removal is off: PAM_SSH_KEY_REMOVAL is not set")
	return true
}

// keyRemovalDetail is a removal as the trail names it.
func keyRemovalDetail(r *store.SSHKeyRemoval) string {
	return fmt.Sprintf("removal:%d target:%s account:%s file:%s fingerprint:%s", r.ID, auditField(r.Target, 128),
		auditField(r.Account, 64), auditField(r.File, 256), auditField(r.Fingerprint, 128))
}

// keyRemovalAlert records a step of a removal and announces it.
func (s *Server) keyRemovalAlert(ctx context.Context, actor, action, detail string) error {
	err := s.auditAs(ctx, actor, action, detail)
	s.alerter.Notify(ctx, alert.Event{Type: action, Actor: actor, Detail: detail, Time: time.Now()})
	return err
}

// requestSSHKeyRemoval is POST /api/standing-ssh-keys/{id}/removal: the {id}
// is a key of the latest scan (GET /api/standing-ssh-keys).
func (s *Server) requestSSHKeyRemoval(w http.ResponseWriter, r *http.Request) {
	if s.sshKeyRemovalOff(w) {
		return
	}
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if len(in.Reason) < 8 || len(in.Reason) > 500 {
		writeError(w, http.StatusUnprocessableEntity, "a removal says why: a reason of 8 to 500 characters")
		return
	}
	keys, err := s.store.ListDiscoveredSSHKeys(r.Context(), 0)
	if err != nil {
		storeError(w, err)
		return
	}
	var key *store.DiscoveredSSHKey
	for i := range keys {
		if keys[i].ID == id {
			key = &keys[i]
		}
	}
	if key == nil {
		writeError(w, http.StatusNotFound, "no such key in the latest scans: scan the target again")
		return
	}
	if key.Managed != "" {
		writeError(w, http.StatusConflict, "PAMv2 manages this key ("+key.Managed+"): it is removed by rotating it, not here")
		return
	}
	p := principalFrom(r.Context())
	rem := &store.SSHKeyRemoval{TargetID: key.TargetID, Account: key.Account, File: key.File, Fingerprint: key.Fingerprint,
		Reason: in.Reason, RequestedBy: p.Name}
	if err := s.store.CreateSSHKeyRemoval(r.Context(), rem); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "a removal of this key from this file is already pending or under way")
			return
		}
		storeError(w, err)
		return
	}
	detail := keyRemovalDetail(rem) + " reason:" + auditField(in.Reason, 500)
	if err := s.keyRemovalAlert(r.Context(), actorFrom(r.Context()), "ssh_key.removal_requested", detail); err != nil {
		// Nobody can approve what the trail does not hold: close it.
		_ = s.store.DecideSSHKeyRemoval(context.WithoutCancel(r.Context()), rem.ID, "system", false, time.Now())
		writeError(w, http.StatusServiceUnavailable, "audit log unavailable; the removal was not asked for")
		return
	}
	writeJSON(w, http.StatusCreated, rem)
}

// listSSHKeyRemovals is GET /api/ssh-key-removals: every removal, newest
// first, and whether removal is on.
func (s *Server) listSSHKeyRemovals(w http.ResponseWriter, r *http.Request) {
	all, err := s.store.ListSSHKeyRemovals(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": s.sshKeyRemoval, "removals": all})
}

// keyRemovalFrom reads the {id} removal, or answers why not.
func (s *Server) keyRemovalFrom(w http.ResponseWriter, r *http.Request) (*store.SSHKeyRemoval, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeError(w, http.StatusBadRequest, "invalid id")
		return nil, false
	}
	rem, err := s.store.GetSSHKeyRemoval(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return nil, false
	}
	return rem, true
}

// refuseSSHKeyRemoval is POST /api/ssh-key-removals/{id}/refuse: a pending
// removal refused (by anyone who may approve it, the one who asked
// included, which withdraws it); or an approved one that went without a
// result for sshKeyRemovalStale closed as interrupted.
func (s *Server) refuseSSHKeyRemoval(w http.ResponseWriter, r *http.Request) {
	rem, ok := s.keyRemovalFrom(w, r)
	if !ok {
		return
	}
	ctx, actor, now := r.Context(), actorFrom(r.Context()), time.Now()
	switch {
	case rem.State == store.SSHKeyRemovalPending:
		if err := s.store.DecideSSHKeyRemoval(ctx, rem.ID, principalFrom(ctx).Name, false, now); err != nil {
			s.keyRemovalConflict(w, err)
			return
		}
		_ = s.keyRemovalAlert(ctx, actor, "ssh_key.removal_refused", keyRemovalDetail(rem))
	case rem.State == store.SSHKeyRemovalApproved && rem.DecidedAt != nil && now.Sub(*rem.DecidedAt) > sshKeyRemovalStale:
		result := "interrupted: no result was recorded; scan the target to see the file"
		if err := s.store.FinishSSHKeyRemoval(ctx, rem.ID, store.SSHKeyRemovalFailed, result, now); err != nil {
			s.keyRemovalConflict(w, err)
			return
		}
		_ = s.keyRemovalAlert(ctx, actor, "ssh_key.removal_failed", keyRemovalDetail(rem)+" reason:interrupted")
	default:
		writeError(w, http.StatusConflict, "this removal is "+rem.State+": only a pending one is refused")
		return
	}
	rem, _ = s.store.GetSSHKeyRemoval(ctx, rem.ID)
	writeJSON(w, http.StatusOK, rem)
}

func (s *Server) keyRemovalConflict(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "this removal was decided or finished meanwhile")
		return
	}
	storeError(w, err)
}

// approveSSHKeyRemoval is POST /api/ssh-key-removals/{id}/approve: a second
// administrator's approval, which removes the key and answers what came of
// it.
func (s *Server) approveSSHKeyRemoval(w http.ResponseWriter, r *http.Request) {
	if s.sshKeyRemovalOff(w) {
		return
	}
	rem, ok := s.keyRemovalFrom(w, r)
	if !ok {
		return
	}
	p := principalFrom(r.Context())
	// The second person is a person: the bootstrap and emergency keys have
	// names of their own, which anyone holding one could use as a second
	// name (the review of 2026-12-17).
	if p.Bootstrap || p.BreakGlass {
		writeError(w, http.StatusForbidden, "a removal is approved by a person, not the bootstrap or emergency key")
		return
	}
	if auth.SamePerson(p.Name, rem.RequestedBy) {
		writeError(w, http.StatusForbidden, "a removal is approved by an administrator other than the one who asked for it")
		return
	}
	if rem.State != store.SSHKeyRemovalPending {
		writeError(w, http.StatusConflict, "this removal is "+rem.State)
		return
	}
	// A key PAMv2 came to manage since the request is rotated, not removed.
	if keys, err := s.store.ListDiscoveredSSHKeys(r.Context(), rem.TargetID); err != nil {
		storeError(w, err)
		return
	} else {
		for _, k := range keys {
			if k.Account == rem.Account && k.File == rem.File && k.Fingerprint == rem.Fingerprint && k.Managed != "" {
				writeError(w, http.StatusConflict, "PAMv2 manages this key now ("+k.Managed+"): it is removed by rotating it; refuse this removal")
				return
			}
		}
	}
	if err := s.store.DecideSSHKeyRemoval(r.Context(), rem.ID, p.Name, true, time.Now()); err != nil {
		s.keyRemovalConflict(w, err)
		return
	}
	// What follows runs to its end once approved, whoever hangs up.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), sshKeyRemovalRun)
	defer cancel()
	actor := actorFrom(ctx)
	state, result := store.SSHKeyRemovalFailed, ""
	if err := s.keyRemovalAlert(ctx, actor, "ssh_key.removal_approved", keyRemovalDetail(rem)+" requested_by:"+auditField(rem.RequestedBy, 128)); err != nil {
		result = "audit log unavailable: nothing was removed"
	} else {
		state, result = s.removeSSHKey(ctx, actor, rem)
	}
	if err := s.store.FinishSSHKeyRemoval(ctx, rem.ID, state, result, time.Now()); err != nil {
		storeError(w, err)
		return
	}
	action := "ssh_key.removed"
	if state == store.SSHKeyRemovalFailed {
		action = "ssh_key.removal_failed"
	}
	_ = s.keyRemovalAlert(ctx, actor, action, keyRemovalDetail(rem)+" result:"+auditField(result, 300))
	out, err := s.store.GetSSHKeyRemoval(ctx, rem.ID)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// removeSSHKey does an approved removal: it reads the file through the
// target's vaulted login, finds the lines holding the key, records them,
// removes them if the file is still what it read, and scans the target
// again. It answers the removal's end state and result.
func (s *Server) removeSSHKey(ctx context.Context, actor string, rem *store.SSHKeyRemoval) (string, string) {
	failed := func(why string) (string, string) { return store.SSHKeyRemovalFailed, why }
	target, err := s.store.GetTarget(ctx, rem.TargetID)
	if err != nil {
		return failed("the target is gone")
	}
	if target.Protocol != "ssh" || !s.protocolAllowed("ssh") {
		return failed("the target is not an ssh target any more")
	}
	read, err := keyscan.ReadCommand(rem.File)
	if err != nil {
		return failed(err.Error())
	}
	creds, err := s.store.ListCredentials(ctx, target.ID, 0, 0)
	if err != nil {
		return failed("the store: " + err.Error())
	}
	var cred *store.Credential
	for _, c := range store.LoginCredentials(creds) {
		if c.SecretEnc != "" && (c.SecretType == "password" || c.SecretType == "ssh_key" || c.SecretType == "") {
			c := c
			cred = &c
			break
		}
	}
	if cred == nil {
		return failed("the target has no vaulted login with a password or key")
	}
	if err := s.guardCommand(ctx, actor, target.Name, "keyremove", read); err != nil {
		return failed("the command rules refused the read")
	}
	if err := s.recordUse(ctx, actor, cred, target.Name, "keyremove"); err != nil {
		return failed("audit log unavailable: nothing was removed")
	}
	secret, err := s.vault.Decrypt(ctx, cred.SecretEnc, store.SecretAAD(cred))
	if err != nil {
		s.audit(ctx, "credential.decrypt_failed", fmt.Sprintf("credential:%d target:%s op:keyremove", cred.ID, target.Name))
		return failed("decryption failed")
	}
	defer func() { secret = "" }()
	res, err := s.sshConnector.Exec(ctx, *target, cred.Username, secret, read)
	if err != nil {
		return failed("reading the file: " + err.Error())
	}
	if res.Truncated {
		return failed("the file is too large to read whole: nothing was removed")
	}
	fr, err := keyscan.ParseRead(res.Output)
	if err != nil {
		return failed(err.Error())
	}
	// A key PAMv2 came to manage since the last scan (a vaulted key on this
	// account, or its own authority) is rotated, not removed: asked of the
	// vault now, not of the scan (the review of 2026-12-17).
	managed, err := s.managedKeys(ctx, actor, target, creds)
	if err != nil {
		return failed("audit log unavailable: nothing was removed")
	}
	if by := managed[rem.Account+"\x00"+rem.Fingerprint]; by != "" {
		return failed("PAMv2 manages this key now (" + by + "): it is rotated, not removed")
	}
	if by := managed["ssh-ca\x00"+rem.Fingerprint]; by != "" {
		return failed("this line trusts PAMv2's own authority: it is not removed here")
	}
	lines := keyscan.Lines(fr.Lines, rem.Fingerprint)
	if len(lines) == 0 {
		return store.SSHKeyRemovalRemoved, "the key was not in the file any more: nothing was removed" + s.rescanSays(ctx, actor, target, rem)
	}
	remove, err := keyscan.RemoveCommand(fr.Path, fr.Hash, lines)
	if err != nil {
		return failed(err.Error())
	}
	if err := s.guardCommand(ctx, actor, target.Name, "keyremove", remove); err != nil {
		return failed("the command rules refused the removal")
	}
	nums := make([]string, len(lines))
	for i, n := range lines {
		nums[i] = strconv.Itoa(n)
	}
	// On record before the file changes, or it does not change.
	if err := s.auditAs(ctx, actor, "ssh_key.removing", keyRemovalDetail(rem)+" path:"+auditField(fr.Path, 256)+
		" lines:"+strings.Join(nums, ",")+" sha256:"+fr.Hash); err != nil {
		return failed("audit log unavailable: nothing was removed")
	}
	res, err = s.sshConnector.Exec(ctx, *target, cred.Username, secret, remove)
	secret = ""
	if err != nil {
		return failed("removing: " + err.Error() + "; scan the target to see the file")
	}
	if err := keyscan.ParseRemove(res.Output); err != nil {
		return failed(err.Error())
	}
	return store.SSHKeyRemovalRemoved, fmt.Sprintf("removed %d line(s) (%s) from %s", len(lines), strings.Join(nums, ","), fr.Path) + s.rescanSays(ctx, actor, target, rem)
}

// rescanSays scans the target again and says whether the key is gone from
// the file.
func (s *Server) rescanSays(ctx context.Context, actor string, target *store.Target, rem *store.SSHKeyRemoval) string {
	_, keys, err := s.scanSSHKeys(ctx, target, actor)
	if err != nil {
		return "; the scan after failed: scan the target again"
	}
	for _, k := range keys {
		if k.Account == rem.Account && k.File == rem.File && k.Fingerprint == rem.Fingerprint {
			return "; the scan after STILL FINDS the key"
		}
	}
	return "; the scan after finds it gone"
}
