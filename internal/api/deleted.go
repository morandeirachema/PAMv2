package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// PAMv2's Phase 37: a deleted credential that can come back. With
// PAM_DELETED_KEEP_DAYS, what an administrator deletes (a target, a
// credential, a shared account) is kept, sealed and out of reach of every
// door, until a date fixed when it was deleted. Whoever may delete a thing may
// restore it (POST /api/deleted/{id}/restore); its grants do not come back.
// Removing it for good before its date takes two administrators, as removing
// a standing key does: if one could do both, keeping it would protect against
// a mistake and not against a person. No agent deletes, restores or reads the
// list.

// deletedLockKey is the sweep's leader lock.
const deletedLockKey = int64(0x70616d5f64656c) // "pam_del"

// deletedSweepInterval is how often what is past its date is looked for.
const deletedSweepInterval = time.Minute

// keepDeleted is ctx for a deletion that is kept, when the deployment keeps
// them, and the Keep that says afterwards what was. A create that is rolled
// back does not ask for it.
func (s *Server) keepDeleted(ctx context.Context) (context.Context, *store.Keep) {
	k := &store.Keep{By: actorFrom(ctx), Until: time.Now().UTC().AddDate(0, 0, s.deletedKeepDays)}
	if s.deletedKeepDays <= 0 {
		return ctx, k
	}
	return store.KeepDeleted(ctx, k), k
}

// keptDetail is what a deletion's row adds when something was kept.
func keptDetail(k *store.Keep) string {
	if k.Item == nil {
		return ""
	}
	return fmt.Sprintf(" deleted:%d keep_until:%s", k.Item.ID, k.Item.KeepUntil.Format(time.RFC3339))
}

// deletedDetail is a kept item as the trail names it.
func deletedDetail(d *store.DeletedItem) string {
	detail := fmt.Sprintf("deleted:%d %s:%d name:%s", d.ID, d.Kind, d.RefID, auditField(d.Name, 128))
	if d.Kind == store.DeletedCredential {
		detail += " target:" + auditField(d.Target, 128)
	}
	return detail
}

// deletedAlert records a step and announces it.
func (s *Server) deletedAlert(ctx context.Context, action, detail string) error {
	err := s.auditAs(ctx, actorFrom(ctx), action, detail)
	s.alerter.Notify(ctx, alert.Event{Type: action, Actor: actorFrom(ctx), Detail: detail, Time: time.Now()})
	return err
}

// deletedCap is what deleting an item of this kind takes, and so restoring it.
func deletedCap(kind string) auth.Capability {
	if kind == store.DeletedTarget {
		return auth.CapManageTargets
	}
	return auth.CapManageCredentials
}

// deletedTarget is the target whose guards an item is under: itself, or the
// one its credential belongs to, there or among all. nil is a shared account,
// or a target that is gone.
func (s *Server) deletedTarget(ctx context.Context, d *store.DeletedItem, all []store.DeletedItem) (*store.Target, error) {
	switch d.Kind {
	case store.DeletedTarget:
		return &store.Target{ID: d.RefID, Name: d.Name, SafeID: d.SafeID}, nil
	case store.DeletedCredential:
		t, err := s.store.GetTarget(ctx, d.TargetID)
		if err == nil {
			return t, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		for _, x := range all {
			if x.Kind == store.DeletedTarget && x.RefID == d.TargetID {
				return &store.Target{ID: x.RefID, Name: x.Name, SafeID: x.SafeID}, nil
			}
		}
	}
	return nil, nil
}

// maySeeDeleted reports whether the caller could have deleted d, and so may
// see that it was.
func (s *Server) maySeeDeleted(ctx context.Context, d *store.DeletedItem, all []store.DeletedItem) bool {
	p := principalFrom(ctx)
	if !p.Can(deletedCap(d.Kind)) {
		return false
	}
	t, err := s.deletedTarget(ctx, d, all)
	if err != nil {
		return false
	}
	if t == nil || t.SafeID == nil || p.IsAdmin() {
		return true
	}
	personal, err := store.EffectiveSafePersonal(ctx, s.store, t)
	return err == nil && !personal || s.canManageSafe(ctx, *t.SafeID)
}

// listDeleted is GET /api/deleted: what the caller may restore, the latest
// first, and for how long a deletion made now is kept (0: it is final). What
// was kept before the setting was turned off is still there.
func (s *Server) listDeleted(w http.ResponseWriter, r *http.Request) {
	all, err := s.store.ListDeleted(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	out := make([]store.DeletedItem, 0, len(all))
	for i := range all {
		if s.maySeeDeleted(r.Context(), &all[i], all) {
			out = append(out, all[i])
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"keep_days": s.deletedKeepDays, "deleted": out})
}

// deletedFrom reads the {id} item, or answers why not. One the caller could
// not have deleted answers as one that is not there.
func (s *Server) deletedFrom(w http.ResponseWriter, r *http.Request) (*store.DeletedItem, bool) {
	id, ok := idParam(w, r)
	if !ok {
		return nil, false
	}
	all, err := s.store.ListDeleted(r.Context())
	if err != nil {
		storeError(w, err)
		return nil, false
	}
	for i := range all {
		if all[i].ID == id && s.maySeeDeleted(r.Context(), &all[i], all) {
			return &all[i], true
		}
	}
	writeError(w, http.StatusNotFound, "not found")
	return nil, false
}

// restoreDeleted is POST /api/deleted/{id}/restore {"name"}: the item back
// under the ids it had, on record first. name is another one for a target or
// a shared account whose own was taken meanwhile. The answer names the grants
// that did not come back.
func (s *Server) restoreDeleted(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &in) || !checkOptionalName(w, "name", in.Name) {
		return
	}
	d, ok := s.deletedFrom(w, r)
	if !ok {
		return
	}
	if d.Kind == store.DeletedCredential {
		if in.Name != "" {
			writeError(w, http.StatusUnprocessableEntity, "a credential comes back under its own username")
			return
		}
		// The target's protocol may have changed since: the same rule that
		// decides a create and a protocol change.
		if t, err := s.store.GetTarget(r.Context(), d.TargetID); err == nil && !secretTypeFitsProtocol(d.SecretType, t.Protocol) {
			writeError(w, http.StatusConflict, fmt.Sprintf("%s is a %s target now, and a %s credential is only valid on %s targets",
				t.Name, t.Protocol, d.SecretType, strings.Join(protocolsFor(d.SecretType), " or ")))
			return
		}
	}
	ctx := r.Context()
	detail := deletedDetail(d)
	if in.Name != "" {
		detail += " as:" + auditField(in.Name, 128)
	}
	if !s.mustAudit(w, ctx, "deleted.restoring", detail) {
		return
	}
	res, err := s.store.RestoreDeleted(ctx, d.ID, store.RestoreOptions{Name: in.Name, At: time.Now()})
	if err != nil {
		s.audit(ctx, "deleted.restore_failed", detail+" reason:"+auditField(err.Error(), 200))
		s.restoreError(w, d, err)
		return
	}
	detail += fmt.Sprintf(" credentials:%d access_not_restored:%d", res.Credentials, len(res.Item.Lost))
	if d.Kind == store.DeletedTarget {
		detail += " require_grant:true"
	}
	_ = s.deletedAlert(ctx, "deleted.restored", detail)
	writeJSON(w, http.StatusOK, res)
}

// restoreError says what stands in the way of a restore, and what to do.
func (s *Server) restoreError(w http.ResponseWriter, d *store.DeletedItem, err error) {
	switch {
	case errors.Is(err, store.ErrRestoreNameTaken):
		writeError(w, http.StatusConflict, "the name "+d.Name+" is taken: restore it under another, {\"name\": \"…\"}")
	case errors.Is(err, store.ErrRestoreTargetGone):
		writeError(w, http.StatusConflict, "its target, "+d.Target+", is not there: restore the target first")
	case errors.Is(err, store.ErrRestoreAccountGone):
		writeError(w, http.StatusConflict, "the shared account it is attached to is not there: restore the account first")
	case errors.Is(err, store.ErrRestoreAttachedAgain):
		writeError(w, http.StatusConflict, "the target holds that shared account again: there is nothing to restore")
	case errors.Is(err, store.ErrRestorePastDate):
		writeError(w, http.StatusConflict, "its date has passed: it is being removed")
	default:
		storeError(w, err)
	}
}

// requestDeletedRemoval is POST /api/deleted/{id}/removal {"reason"}: one
// administrator asks to remove an item for good before its date.
func (s *Server) requestDeletedRemoval(w http.ResponseWriter, r *http.Request) {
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
	d, ok := s.deletedFrom(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if err := s.store.AskDeletedRemoval(ctx, d.ID, principalFrom(ctx).Name, in.Reason, time.Now()); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "its removal is already asked for")
			return
		}
		storeError(w, err)
		return
	}
	if err := s.deletedAlert(ctx, "deleted.removal_requested", deletedDetail(d)+" reason:"+auditField(in.Reason, 500)); err != nil {
		// Nobody can approve what the trail does not hold.
		_ = s.store.RefuseDeletedRemoval(context.WithoutCancel(ctx), d.ID)
		writeError(w, http.StatusServiceUnavailable, "audit log unavailable; the removal was not asked for")
		return
	}
	s.writeDeleted(w, r, d.ID)
}

// refuseDeletedRemoval is POST /api/deleted/{id}/removal/refuse: the request
// refused, or withdrawn by the one who made it. The item stays until its date.
func (s *Server) refuseDeletedRemoval(w http.ResponseWriter, r *http.Request) {
	d, ok := s.deletedFrom(w, r)
	if !ok {
		return
	}
	if err := s.store.RefuseDeletedRemoval(r.Context(), d.ID); err != nil {
		s.deletedRemovalError(w, err)
		return
	}
	_ = s.deletedAlert(r.Context(), "deleted.removal_refused", deletedDetail(d)+" requested_by:"+auditField(d.RemovalBy, 128))
	s.writeDeleted(w, r, d.ID)
}

// approveDeletedRemoval is POST /api/deleted/{id}/removal/approve: a second
// administrator's approval, which removes the item and its envelopes for good.
func (s *Server) approveDeletedRemoval(w http.ResponseWriter, r *http.Request) {
	d, ok := s.deletedFrom(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	p := principalFrom(ctx)
	switch {
	case d.RemovalBy == "":
		s.deletedRemovalError(w, store.ErrConflict)
		return
	case p.Bootstrap || p.BreakGlass: // a name of its own, which its holder could use as a second one
		writeError(w, http.StatusForbidden, "a removal is approved by a person, not the bootstrap or emergency key")
		return
	case auth.SamePerson(p.Name, d.RemovalBy):
		writeError(w, http.StatusForbidden, "a removal is approved by an administrator other than the one who asked for it")
		return
	}
	detail := deletedDetail(d) + " requested_by:" + auditField(d.RemovalBy, 128)
	if err := s.deletedAlert(ctx, "deleted.removal_approved", detail); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit log unavailable; nothing was removed")
		return
	}
	// Only while that request stands: one withdrawn, or an item restored,
	// since it was read is not removed.
	if err := s.store.RemoveDeletedAsked(ctx, d.ID, d.RemovalBy); err != nil {
		s.audit(ctx, "deleted.removal_failed", detail+" reason:"+auditField(err.Error(), 200))
		s.deletedRemovalError(w, err)
		return
	}
	s.audit(ctx, "deleted.removed", detail)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deletedRemovalError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "nobody is asking to remove it")
		return
	}
	storeError(w, err)
}

func (s *Server) writeDeleted(w http.ResponseWriter, r *http.Request, id int64) {
	d, err := s.store.GetDeleted(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// RunDeletedSweeper removes what is past its date, at start and every minute,
// from one replica. It runs whatever the setting: what was kept while it was
// on still has its date.
func (s *Server) RunDeletedSweeper(ctx context.Context) {
	pass := func(now time.Time) {
		if _, err := s.store.WithLeaderLock(ctx, deletedLockKey, func(c context.Context) error {
			s.SweepDeleted(c, now)
			return nil
		}); err != nil {
			s.log.Warn("deleted items: the lock is unavailable, skipping a pass", "err", err)
		}
	}
	pass(time.Now())
	ticker := time.NewTicker(deletedSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			pass(now)
		}
	}
}

// SweepDeleted is one pass, exported so a test can choose its instant. It
// returns how many items it removed, each on record before it goes.
func (s *Server) SweepDeleted(ctx context.Context, now time.Time) int {
	ctx = systemContext(ctx)
	all, err := s.store.ListDeleted(ctx)
	if err != nil {
		s.log.Error("deleted items: the list could not be read", "err", err)
		return 0
	}
	n := 0
	for i := range all {
		d := &all[i]
		if d.KeepUntil.After(now) {
			continue
		}
		if err := s.auditAs(ctx, actorFrom(ctx), "deleted.expired", deletedDetail(d)+" keep_until:"+d.KeepUntil.UTC().Format(time.RFC3339)); err != nil {
			return n // auditAs logged it: nothing goes that the trail does not hold
		}
		if err := s.store.RemoveDeletedPast(ctx, d.ID, now); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.log.Error("a deleted item past its date could not be removed", "deleted", d.ID, "err", err)
			continue
		}
		n++
	}
	return n
}
