package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/dirgroups"
	"github.com/morandeirachema/pamv2/internal/report"
	"github.com/morandeirachema/pamv2/internal/store"
)

// PAMv2's Phase 33: just-in-time directory groups. An access request may name
// a directory group of PAM_DIRECTORY_GROUPS_FILE in place of a target. It is
// decided as any access request is, by the approvers the group's rule names
// (an approval chain in a target's syntax, and a floor of distinct
// approvers), four eyes always. Once it is approved and its window has begun,
// the worker puts the requester's own account in the group — the account the
// directory's sign-in finds for their name, never one a request names — and
// takes it out at the window's end, on revocation (a cancel), and when the
// person's access is cut (a lock, a deactivation, a deletion, the directory
// disabling them). Every change is a row of the trail written before the
// directory is changed, and a change the trail cannot take is not made.
//
// What the directory holds is read back (reconciled): a member PAMv2 did not
// put there is a finding of the hygiene report and an alert, and one PAMv2
// put there that is gone is said in the trail and no longer held.
//
// No agent asks for a group: an agent holds no directory account, no tool of
// the agent broker's reaches this, and the request is refused to anything
// that is not a person signed in as themselves.

// directoryGroupActor is the actor of every change the worker makes.
const directoryGroupActor = "system-directory-groups"

const directoryGroupLockKey = int64(0x70616d5f646772) // "pam_dgr"

// directoryGroupTick is how often the worker looks for a change that is due:
// a window ends within a second of its end, on whichever replica leads.
const directoryGroupTick = time.Second

// directoryGroupMaxBackoff bounds the wait before a change the directory did
// not take is tried again.
const directoryGroupMaxBackoff = 5 * time.Minute

// directoryGroupsOn reports whether a deployment names directory groups.
func (s *Server) directoryGroupsOn() bool { return s.dirGroups != nil && s.groupDir != nil }

// kickDirectoryGroups wakes this replica's worker: a decision made a change
// due. The tick does it on any other replica.
func (s *Server) kickDirectoryGroups() {
	select {
	case s.dirGroupKick <- struct{}{}:
	default:
	}
}

// personForGroups reports whether p may ask for a group: a person signed in
// as themselves. An agent holds no directory account; the bootstrap and
// emergency keys are nobody's.
func personForGroups(p *auth.Principal) bool {
	return p != nil && p.Name != "" && p.Role != auth.RoleAgent && !p.Bootstrap && !p.BreakGlass
}

// requestSubject is the subject of an access request as audit details and
// alerts write it: target:<id>, or group:<name>.
func requestSubject(ar *store.AccessRequest) string {
	if ar.DirectoryGroup != "" {
		return "group:" + ar.DirectoryGroup
	}
	return fmt.Sprintf("target:%d", ar.TargetID)
}

// requestSubjectName is the subject as a person reads it (Slack, an invite).
func (s *Server) requestSubjectName(ctx context.Context, ar *store.AccessRequest) string {
	if ar.DirectoryGroup != "" {
		return "directory group " + ar.DirectoryGroup
	}
	if t, err := s.store.GetTarget(ctx, ar.TargetID); err == nil {
		return t.Name
	}
	return fmt.Sprintf("target #%d", ar.TargetID)
}

// errGroupNotManaged refuses a decision on a request for a group this
// deployment no longer names.
var errGroupNotManaged = errors.New("this directory group is no longer one PAMv2 manages; deny the request")

// approvalTiersForRequest is the approval chain a request waits on: its
// group's rule's, or its target's. A group no longer named has no chain here;
// its approval is refused in the decision itself.
func (s *Server) approvalTiersForRequest(ctx context.Context, ar *store.AccessRequest) ([]store.ApprovalTier, error) {
	if ar.DirectoryGroup == "" {
		return s.approvalTiersForTarget(ctx, ar.TargetID)
	}
	rule, ok := s.dirGroups.Get(ar.DirectoryGroup)
	if !ok {
		return nil, nil
	}
	return rule.Tiers(), nil
}

// approvalFloorForRequest is the distinct approvers a request needs at least:
// its group's rule's floor, or its target's safe's.
func (s *Server) approvalFloorForRequest(ctx context.Context, ar *store.AccessRequest) (int, error) {
	if ar.DirectoryGroup == "" {
		return s.approvalFloorForTarget(ctx, ar.TargetID)
	}
	rule, _ := s.dirGroups.Get(ar.DirectoryGroup)
	return rule.MinApprovers, nil
}

// admitGroupRequest checks a request for a group before it is filed, and
// returns its rule: the deployment names groups and this one; the caller is
// a person, asking for nothing else at once; the request is neither
// single-use nor recurring; the person has no other request for the group
// open; and the directory has an account of theirs. Each refusal answers.
func (s *Server) admitGroupRequest(w http.ResponseWriter, r *http.Request, group string, in *accessRequestIn) (dirgroups.Rule, bool) {
	ctx := r.Context()
	if !s.directoryGroupsOn() {
		writeError(w, http.StatusUnprocessableEntity, "no directory group is managed here (PAM_DIRECTORY_GROUPS_FILE)")
		return dirgroups.Rule{}, false
	}
	if in.TargetID != 0 {
		writeError(w, http.StatusUnprocessableEntity, "a request names a target or a directory group, not both")
		return dirgroups.Rule{}, false
	}
	p := principalFrom(ctx)
	if !personForGroups(p) {
		s.audit(ctx, "authz.denied", "POST /api/access-requests reason:directory-group-needs-a-person group:"+auditField(group, 64))
		writeError(w, http.StatusForbidden, "a directory group is asked for by a person, for their own account")
		return dirgroups.Rule{}, false
	}
	rule, ok := s.dirGroups.Get(group)
	if !ok {
		writeError(w, http.StatusNotFound, "no such directory group")
		return dirgroups.Rule{}, false
	}
	if in.OneTime || in.RecurDays != 0 {
		writeError(w, http.StatusUnprocessableEntity, "a group's window is neither single-use nor recurring")
		return dirgroups.Rule{}, false
	}
	open, err := s.store.ListDirectoryGroupRequests(ctx, true, 0)
	if err != nil {
		storeError(w, err)
		return dirgroups.Rule{}, false
	}
	now := time.Now()
	for _, o := range open {
		if o.DirectoryGroup == group && auth.SamePerson(o.Requester, p.Name) && (o.GroupHeld() || now.Before(o.ExpiresAt)) {
			writeError(w, http.StatusConflict, fmt.Sprintf("request %d for this group is still open", o.ID))
			return dirgroups.Rule{}, false
		}
	}
	_, found, err := s.groupDir.Account(ctx, p.Name)
	if err != nil {
		s.log.Warn("directory groups: the directory could not be asked for an account", "user", p.Name, "err", err)
		writeError(w, http.StatusBadGateway, "the directory could not be reached")
		return dirgroups.Rule{}, false
	}
	if !found {
		writeError(w, http.StatusUnprocessableEntity, "the directory has no account of yours to put in the group")
		return dirgroups.Rule{}, false
	}
	return rule, true
}

// groupWindow is a request for rule's window: from not_before (or now) to
// not_after, by default the approval window, never longer than the rule's.
func (s *Server) groupWindow(w http.ResponseWriter, rule dirgroups.Rule, in *accessRequestIn) (time.Time, bool) {
	start := time.Now()
	if in.NotBefore != nil && in.NotBefore.After(start) {
		start = *in.NotBefore
	}
	longest := time.Duration(rule.MaxMinutes) * time.Minute
	if in.NotAfter == nil {
		return start.Add(min(s.rt().approvalWindow, longest)).UTC(), true
	}
	end := in.NotAfter.UTC()
	switch {
	case !end.After(start):
		writeError(w, http.StatusUnprocessableEntity, "not_after must come after the window's start")
		return time.Time{}, false
	case end.Sub(start) > longest:
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("the group's rule allows a window of at most %d minutes", rule.MaxMinutes))
		return time.Time{}, false
	}
	return end, true
}

// endDirectoryGroups ends the memberships username holds or may yet hold,
// because their access was cut; the worker takes them out at once. Best
// effort, as the cut it follows: a failure is logged and on record.
func (s *Server) endDirectoryGroups(ctx context.Context, username, reason string) {
	n, err := s.store.EndDirectoryGroupRequests(ctx, username, reason)
	if err != nil {
		s.log.Error("could not end directory group memberships", "user", username, "reason", reason, "err", err)
		s.audit(ctx, "directory.group_end_failed", fmt.Sprintf("user:%s reason:%s", auditField(username, 128), reason))
		return
	}
	if n > 0 {
		s.kickDirectoryGroups()
	}
}

// directoryGroupCut are the reasons of cutUserAccess that end a person's
// memberships: their access is cut, not changed.
var directoryGroupCut = map[string]bool{"locked": true, "user-deleted": true, "deactivated": true}

// --- the worker ---

// DirectoryGroupPass says what one pass of the worker did.
type DirectoryGroupPass struct {
	Added    int `json:"added"`
	Removed  int `json:"removed"`
	Closed   int `json:"closed"`
	Deferred int `json:"deferred"`
}

// RunDirectoryGroupWorker makes the changes that come due, every second and
// whenever a decision wakes it, and reads every group back every
// reconcileEvery, until ctx is cancelled, on one replica at a time. A
// deployment that names no group changes nothing and starts nothing.
func (s *Server) RunDirectoryGroupWorker(ctx context.Context, reconcileEvery time.Duration) {
	if !s.directoryGroupsOn() {
		s.warnHeldWithoutGroups(ctx)
		return
	}
	if reconcileEvery <= 0 {
		reconcileEvery = 15 * time.Minute
	}
	s.log.Info("directory groups started", "groups", len(s.dirGroups.List()), "reconcile", reconcileEvery.String())
	var lastReconcile time.Time
	pass := func() {
		now := time.Now()
		reconcile := now.Sub(lastReconcile) >= reconcileEvery
		ran, err := s.store.WithLeaderLock(systemContext(ctx), directoryGroupLockKey, func(c context.Context) error {
			s.dirGroupMu.Lock()
			defer s.dirGroupMu.Unlock()
			s.applyDirectoryGroups(c, now)
			if reconcile {
				s.reconcileDirectoryGroups(c, now, directoryGroupActor)
			}
			return nil
		})
		if err != nil {
			s.log.Warn("directory groups did not run", "err", err)
		}
		if ran && reconcile {
			lastReconcile = now
		}
	}
	pass()
	ticker := time.NewTicker(directoryGroupTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pass()
		case <-s.dirGroupKick:
			pass()
		}
	}
}

// warnHeldWithoutGroups says, at start, that PAMv2 still holds people in
// directory groups it no longer manages: nothing will take them out.
func (s *Server) warnHeldWithoutGroups(ctx context.Context) {
	open, err := s.store.ListDirectoryGroupRequests(ctx, true, 0)
	if err != nil {
		return
	}
	held := 0
	for i := range open {
		if open[i].GroupHeld() {
			held++
		}
	}
	if held > 0 {
		s.log.Warn("PAMv2 holds people in directory groups and no group is managed now (PAM_DIRECTORY_GROUPS_FILE): nothing will take them out", "held", held)
	}
}

// RunDirectoryGroupsOnce makes the changes due at now, once: what the
// worker does every second, for a test or an operator's one-off.
func (s *Server) RunDirectoryGroupsOnce(ctx context.Context, now time.Time) DirectoryGroupPass {
	if !s.directoryGroupsOn() {
		return DirectoryGroupPass{}
	}
	s.dirGroupMu.Lock()
	defer s.dirGroupMu.Unlock()
	return s.applyDirectoryGroups(systemContext(ctx), now)
}

// ReconcileDirectoryGroupsOnce reads every group back at now, once.
func (s *Server) ReconcileDirectoryGroupsOnce(ctx context.Context, now time.Time) []store.DirectoryGroupReconcile {
	if !s.directoryGroupsOn() {
		return nil
	}
	s.dirGroupMu.Lock()
	defer s.dirGroupMu.Unlock()
	return s.reconcileDirectoryGroups(systemContext(ctx), now, directoryGroupActor)
}

// applyDirectoryGroups makes each change due at now. The caller holds
// dirGroupMu (and, in the worker, the leader lock).
func (s *Server) applyDirectoryGroups(ctx context.Context, now time.Time) DirectoryGroupPass {
	var pass DirectoryGroupPass
	due, err := s.store.DueDirectoryGroupRequests(ctx, now, 200)
	if err != nil {
		s.log.Warn("directory groups: the due requests could not be read", "err", err)
		return pass
	}
	if len(due) == 0 {
		return pass
	}
	open, err := s.store.ListDirectoryGroupRequests(ctx, true, 0)
	if err != nil {
		s.log.Warn("directory groups: the open requests could not be read", "err", err)
		return pass
	}
	for i := range due {
		ar := &due[i]
		var outcome string
		switch {
		case ar.GroupAddedAt != nil:
			outcome = s.takeOutOfGroup(ctx, ar, open, now)
		case ar.Status == "approved" && ar.GroupEndReason == "" && now.Before(ar.ExpiresAt):
			outcome = s.putInGroup(ctx, ar, now)
		default:
			outcome = s.closeGroupRequest(ctx, ar, now, groupEndReason(ar))
		}
		switch outcome {
		case "added":
			pass.Added++
		case "removed":
			pass.Removed++
		case "closed":
			pass.Closed++
		case "deferred":
			pass.Deferred++
		}
	}
	return pass
}

// groupEndReason is why a membership ends now: the access cut that ended it,
// a cancel, a request no longer approved, or its window.
func groupEndReason(ar *store.AccessRequest) string {
	switch {
	case ar.GroupEndReason != "":
		return ar.GroupEndReason
	case ar.Status == "cancelled":
		return "cancelled"
	case ar.Status != "approved":
		return ar.Status
	}
	return "window-ended"
}

// groupDetail is the part of every row about a request's membership.
func groupDetail(ar *store.AccessRequest) string {
	return fmt.Sprintf("request:%d user:%s group:%s", ar.ID, auditField(ar.Requester, 128), ar.DirectoryGroup)
}

// putInGroup adds the requester's own account to the group, on record first.
func (s *Server) putInGroup(ctx context.Context, ar *store.AccessRequest, now time.Time) string {
	rule, ok := s.dirGroups.Get(ar.DirectoryGroup)
	if !ok {
		return s.closeGroupRequest(ctx, ar, now, "rule-removed")
	}
	// A person whose row is locked or inactive is not added, whatever the
	// request says; one with no row signs in at the directory alone.
	if u, err := s.store.GetUserByUsername(ctx, ar.Requester); err == nil {
		if !u.Active || u.LockedAt(now) {
			return s.closeGroupRequest(ctx, ar, now, "access-cut")
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return s.deferGroupChange(ctx, ar, now, "add", err)
	}
	memberDN, found, err := s.groupDir.Account(ctx, ar.Requester)
	if err != nil {
		return s.deferGroupChange(ctx, ar, now, "add", err)
	}
	if !found {
		return s.closeGroupRequest(ctx, ar, now, "no-account")
	}
	already, err := s.groupDir.IsMember(ctx, rule.DN, memberDN)
	if err != nil {
		return s.deferGroupChange(ctx, ar, now, "add", err)
	}
	detail := groupDetail(ar) + fmt.Sprintf(" dn:%s member:%s until:%s", auditField(rule.DN, 256), auditField(memberDN, 256),
		ar.ExpiresAt.UTC().Format(time.RFC3339))
	if already {
		detail += " already_member:true"
	}
	// On record before the directory is changed: a change the trail cannot
	// take is not made.
	if err := s.auditAs(ctx, directoryGroupActor, "directory.group_add", detail); err != nil {
		return s.deferGroupChange(ctx, ar, now, "add", errNotRecorded)
	}
	if !already {
		if err := s.groupDir.AddMember(ctx, rule.DN, memberDN); err != nil {
			return s.deferGroupChange(ctx, ar, now, "add", err)
		}
	}
	if err := s.store.MarkDirectoryGroupAdded(ctx, ar.ID, rule.DN, memberDN, now); err != nil {
		// The account is in the group and the row does not say so: the next
		// pass adds it again (a member already there is no change) and
		// records it then.
		s.log.Error("directory groups: an addition could not be recorded on its request", "request", ar.ID, "err", err)
		return "deferred"
	}
	return "added"
}

// takeOutOfGroup removes the account PAMv2 put in the group, on record first.
// One already gone was taken out outside PAMv2, and is said so. One another
// open request of the same person still holds in its window stays.
func (s *Server) takeOutOfGroup(ctx context.Context, ar *store.AccessRequest, open []store.AccessRequest, now time.Time) string {
	reason := groupEndReason(ar)
	detail := groupDetail(ar) + fmt.Sprintf(" dn:%s member:%s reason:%s", auditField(ar.GroupDN, 256), auditField(ar.GroupMemberDN, 256), reason)
	for i := range open {
		o := &open[i]
		if o.ID != ar.ID && o.GroupHeld() && o.Status == "approved" && o.GroupEndReason == "" && now.Before(o.ExpiresAt) &&
			auth.SamePerson(o.Requester, ar.Requester) && dirgroups.SameDN(o.GroupDN, ar.GroupDN) && dirgroups.SameDN(o.GroupMemberDN, ar.GroupMemberDN) {
			if err := s.auditAs(ctx, directoryGroupActor, "directory.group_remove", detail+fmt.Sprintf(" kept_by:request:%d", o.ID)); err != nil {
				return s.deferGroupChange(ctx, ar, now, "remove", errNotRecorded)
			}
			return s.markGroupRemoved(ctx, ar, now, reason)
		}
	}
	member, err := s.groupDir.IsMember(ctx, ar.GroupDN, ar.GroupMemberDN)
	if err != nil {
		return s.deferGroupChange(ctx, ar, now, "remove", err)
	}
	if !member {
		_ = s.auditAs(ctx, directoryGroupActor, "directory.group_removed_outside", groupDetail(ar)+
			fmt.Sprintf(" dn:%s member:%s found:at-removal", auditField(ar.GroupDN, 256), auditField(ar.GroupMemberDN, 256)))
		return s.markGroupRemoved(ctx, ar, now, "outside")
	}
	if err := s.auditAs(ctx, directoryGroupActor, "directory.group_remove", detail); err != nil {
		return s.deferGroupChange(ctx, ar, now, "remove", errNotRecorded)
	}
	if err := s.groupDir.RemoveMember(ctx, ar.GroupDN, ar.GroupMemberDN); err != nil {
		return s.deferGroupChange(ctx, ar, now, "remove", err)
	}
	return s.markGroupRemoved(ctx, ar, now, reason)
}

// markGroupRemoved records a membership's end on its request.
func (s *Server) markGroupRemoved(ctx context.Context, ar *store.AccessRequest, now time.Time, reason string) string {
	if err := s.store.MarkDirectoryGroupRemoved(ctx, ar.ID, now, reason); err != nil {
		s.log.Error("directory groups: a removal could not be recorded on its request", "request", ar.ID, "err", err)
		return "deferred"
	}
	return "removed"
}

// closeGroupRequest ends a request that will put nobody in the group: never
// added, and now cancelled, cut, past its window, or refused.
func (s *Server) closeGroupRequest(ctx context.Context, ar *store.AccessRequest, now time.Time, reason string) string {
	detail := groupDetail(ar) + " reason:" + reason
	if ar.GroupAttempts > 0 {
		detail += fmt.Sprintf(" attempts:%d last_error:%s", ar.GroupAttempts, auditField(ar.GroupLastError, 200))
	}
	_ = s.auditAs(ctx, directoryGroupActor, "directory.group_add_refused", detail)
	if err := s.store.MarkDirectoryGroupRemoved(ctx, ar.ID, now, reason); err != nil {
		s.log.Error("directory groups: a request could not be closed", "request", ar.ID, "err", err)
		return "deferred"
	}
	return "closed"
}

// deferGroupChange records a change the directory did not take, on the
// request and in the trail, and when it is tried again. A removal that fails
// is also an alert, the first time: somebody stays in a group past their
// window until it is made.
func (s *Server) deferGroupChange(ctx context.Context, ar *store.AccessRequest, now time.Time, op string, cause error) string {
	wait := directoryGroupMaxBackoff
	if ar.GroupAttempts < 8 {
		wait = min(time.Second<<(ar.GroupAttempts+1), directoryGroupMaxBackoff)
	}
	reason := auditfmtBound(cause.Error(), 300)
	attempts, err := s.store.DeferDirectoryGroupChange(ctx, ar.ID, now.Add(wait), reason)
	if err != nil {
		s.log.Error("directory groups: a failed change could not be recorded", "request", ar.ID, "err", err)
		return "deferred"
	}
	detail := groupDetail(ar) + fmt.Sprintf(" attempts:%d next:%s reason:%s", attempts, now.Add(wait).UTC().Format(time.RFC3339), auditField(reason, 200))
	_ = s.auditAs(ctx, directoryGroupActor, "directory.group_"+op+"_failed", detail)
	if op == "remove" && attempts == 1 {
		s.alerter.Notify(ctx, alert.Event{Type: "directory.group_remove_failed", Actor: directoryGroupActor, Detail: detail, Time: now})
	}
	return "deferred"
}

// reconcileDirectoryGroups reads every group back against what PAMv2 holds
// there, and keeps the reading; its rows are actor's, the worker's or the
// person who asked for a reading. The caller holds dirGroupMu.
func (s *Server) reconcileDirectoryGroups(ctx context.Context, now time.Time, actor string) []store.DirectoryGroupReconcile {
	open, err := s.store.ListDirectoryGroupRequests(ctx, true, 0)
	if err != nil {
		s.log.Warn("directory groups: the open requests could not be read", "err", err)
		return nil
	}
	before := map[string]store.DirectoryGroupReconcile{}
	if prev, err := s.store.ListDirectoryGroupReconciles(ctx); err == nil {
		for _, p := range prev {
			before[p.Group] = p
		}
	}
	var out []store.DirectoryGroupReconcile
	for _, rule := range s.dirGroups.List() {
		rec := store.DirectoryGroupReconcile{Group: rule.Name, GroupDN: rule.DN, ReconciledAt: now.UTC(), Outside: []string{}}
		where := fmt.Sprintf("group:%s dn:%s", rule.Name, auditField(rule.DN, 256))
		members, err := s.groupDir.Members(ctx, rule.DN)
		if err != nil {
			rec.Error = auditfmtBound(err.Error(), 300)
			_ = s.auditAs(ctx, actor, "directory.group_reconcile_failed", where+" reason:"+auditField(rec.Error, 200))
			s.putReconcile(ctx, rec)
			out = append(out, rec)
			continue
		}
		var holds []dirgroups.Hold
		byID := map[int64]*store.AccessRequest{}
		for i := range open {
			o := &open[i]
			if o.GroupHeld() && o.DirectoryGroup == rule.Name && dirgroups.SameDN(o.GroupDN, rule.DN) {
				holds = append(holds, dirgroups.Hold{RequestID: o.ID, Member: o.GroupMemberDN})
				byID[o.ID] = o
			}
		}
		outside, gone := dirgroups.Judge(members, holds)
		taken := 0
		for _, h := range gone {
			// A group read in part (a directory that answers in ranges and
			// stopped) must not take anybody for gone: the group is asked.
			if still, err := s.groupDir.IsMember(ctx, rule.DN, h.Member); err != nil || still {
				continue
			}
			ar := byID[h.RequestID]
			_ = s.auditAs(ctx, actor, "directory.group_removed_outside", groupDetail(ar)+
				fmt.Sprintf(" dn:%s member:%s found:at-reconcile", auditField(rule.DN, 256), auditField(h.Member, 256)))
			if s.markGroupRemoved(ctx, ar, now, "outside") == "removed" {
				taken++
			}
		}
		for _, m := range outside {
			if seenOutside(before[rule.Name], m) {
				continue
			}
			detail := where + " member:" + auditField(m, 256)
			_ = s.auditAs(ctx, actor, "directory.group_member_outside", detail)
			s.alerter.Notify(ctx, alert.Event{Type: "directory.group_member_outside", Actor: actor, Detail: detail, Time: now})
		}
		if outside != nil {
			rec.Outside = outside
		}
		rec.Members, rec.Held = len(members), len(holds)-taken
		s.putReconcile(ctx, rec)
		_ = s.auditAs(ctx, actor, "directory.group_reconciled",
			where+fmt.Sprintf(" members:%d held:%d outside:%d gone:%d", rec.Members, rec.Held, len(outside), taken))
		out = append(out, rec)
	}
	return out
}

// seenOutside reports whether the reading before already found member
// outside: the trail and the alert say a member once, when first found.
func seenOutside(before store.DirectoryGroupReconcile, member string) bool {
	for _, m := range before.Outside {
		if dirgroups.SameDN(m, member) {
			return true
		}
	}
	return false
}

func (s *Server) putReconcile(ctx context.Context, rec store.DirectoryGroupReconcile) {
	if err := s.store.PutDirectoryGroupReconcile(ctx, rec); err != nil {
		s.log.Warn("directory groups: a reading could not be kept", "group", rec.Group, "err", err)
	}
}

// --- what is managed, and what is found ---

// managedReconciles is the latest reading of each group this deployment
// still names (a group taken out of the file keeps its last reading, which
// no longer counts).
func (s *Server) managedReconciles(ctx context.Context) ([]store.DirectoryGroupReconcile, error) {
	if !s.directoryGroupsOn() {
		return nil, nil
	}
	recs, err := s.store.ListDirectoryGroupReconciles(ctx)
	if err != nil {
		return nil, err
	}
	out := recs[:0:0]
	for _, r := range recs {
		if rule, ok := s.dirGroups.Get(r.Group); ok && dirgroups.SameDN(rule.DN, r.GroupDN) {
			out = append(out, r)
		}
	}
	return out, nil
}

// directoryGroupHygiene is the groups' readings as findings of the hygiene
// report.
func directoryGroupHygiene(recs []store.DirectoryGroupReconcile) []report.HygieneFinding {
	var outside, unread []string
	for _, r := range recs {
		if r.Error != "" {
			unread = append(unread, r.Group+" ("+r.Error+")")
			continue
		}
		for _, m := range r.Outside {
			outside = append(outside, m+" in "+r.Group)
		}
	}
	var out []report.HygieneFinding
	if len(outside) > 0 {
		out = append(out, report.HygieneFinding{ID: "directory_group_member_outside", Theme: "directory_groups", Severity: "high",
			Title:    "A member PAMv2 did not put in a directory group it manages",
			Subjects: outside,
			Detail: "A group PAMv2 manages is just in time: every member is somebody an approved request put there for a window. " +
				"These were put there outside PAMv2, and stand until somebody takes them out.",
			Remediation: []string{
				"Find who added the member, in the directory's own audit log, and whether it was meant.",
				"Take the member out in the directory; if they need the group, they ask for it through PAMv2 (menu 5).",
				"Verify: POST /api/directory-groups/reconcile (menu 53, F9), and the finding is gone from this report.",
			}})
	}
	if len(unread) > 0 {
		out = append(out, report.HygieneFinding{ID: "directory_group_unread", Theme: "directory_groups", Severity: "medium",
			Title:    "A directory group PAMv2 manages could not be read",
			Subjects: unread,
			Detail:   "Its members could not be read back, so a member added outside PAMv2 would not be found.",
			Remediation: []string{
				"Check the group's dn in PAM_DIRECTORY_GROUPS_FILE and that the account PAMv2 binds as may read its members.",
				"Verify: POST /api/directory-groups/reconcile, and the group's reading has no error.",
			}})
	}
	return out
}

// --- routes ---

// listDirectoryGroups implements GET /api/directory-groups: the groups a
// person may ask for, and how each is decided.
func (s *Server) listDirectoryGroups(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"groups": s.dirGroups.List()})
}

// listDirectoryGroupMemberships implements GET
// /api/directory-groups/memberships[?open=true]: the requests for a group
// and what PAMv2 did in the directory for each, newest first; each group's
// latest reading; and the findings.
func (s *Server) listDirectoryGroupMemberships(w http.ResponseWriter, r *http.Request) {
	open := r.URL.Query().Get("open") == "true"
	reqs, err := s.store.ListDirectoryGroupRequests(r.Context(), open, 200)
	if err != nil {
		storeError(w, err)
		return
	}
	recs, err := s.managedReconciles(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	findings := directoryGroupHygiene(recs)
	if findings == nil {
		findings = []report.HygieneFinding{}
	}
	if reqs == nil {
		reqs = []store.AccessRequest{}
	}
	if recs == nil {
		recs = []store.DirectoryGroupReconcile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": reqs, "reconciles": recs, "findings": findings})
}

// reconcileDirectoryGroupsHandler implements POST
// /api/directory-groups/reconcile: every group read back now, under the
// worker's lock, so that it never runs beside a pass.
func (s *Server) reconcileDirectoryGroupsHandler(w http.ResponseWriter, r *http.Request) {
	var out []store.DirectoryGroupReconcile
	ran, err := s.store.WithLeaderLock(r.Context(), directoryGroupLockKey, func(c context.Context) error {
		s.dirGroupMu.Lock()
		defer s.dirGroupMu.Unlock()
		out = s.reconcileDirectoryGroups(c, time.Now(), actorFrom(r.Context()))
		return nil
	})
	if err != nil {
		storeError(w, err)
		return
	}
	if !ran {
		writeError(w, http.StatusConflict, "a pass over the groups is running on another replica; try again")
		return
	}
	if out == nil {
		out = []store.DirectoryGroupReconcile{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"reconciles": out})
}
