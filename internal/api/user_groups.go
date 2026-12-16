package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// maxRowGroups bounds the groups an administrator or a provider puts on one
// row; a principal carries no more (auth.CanonicalGroups).
const maxRowGroups = 256

// rowGroupName is the one spelling of a group that may be put on a person's
// row (PAMv2's Phase 23), or why it may not. Beside the naming rule it refuses
// the name of a role or of a profile: a policy rule's `approvers:` admits
// roles and groups in one list (auth.ApproverGroups), so a group called
// "admin" would read there as the role, and a group gives no role.
func (s *Server) rowGroupName(ctx context.Context, typed string) (string, error) {
	if err := validGroupName(typed); err != nil {
		return "", err
	}
	name := auth.CanonicalGroup(typed)
	if _, err := auth.ParseGrantRole(name); err == nil {
		return "", fmt.Errorf("is the name of a role, and a group gives no role")
	}
	profiles, err := s.store.ListProfiles(ctx)
	if err != nil {
		return "", fmt.Errorf("could not be checked against the profiles")
	}
	for _, p := range profiles {
		if auth.CanonicalGroup(p.Name) == name {
			return "", fmt.Errorf("is the name of a profile, and a group gives no role")
		}
	}
	return name, nil
}

// rowGroups is rowGroupName over a list: each name in its one spelling, once.
func (s *Server) rowGroups(ctx context.Context, typed []string) ([]string, error) {
	out := make([]string, 0, len(typed))
	for _, g := range typed {
		name, err := s.rowGroupName(ctx, g)
		if err != nil {
			return nil, fmt.Errorf("group %q %w", g, err)
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	if len(out) > maxRowGroups {
		return nil, fmt.Errorf("a person holds %d groups at most", maxRowGroups)
	}
	return out, nil
}

// groupsHolder reports whether a users row may hold groups at all. A group is
// of people (PAMv2's Phase 16): a row in the non-human role holds none,
// whoever asks.
func groupsHolder(u *store.User) bool { return auth.Role(u.Role) != auth.RoleAgent }

// changeGroups is the one way a row's groups change after it is made (PAMv2's
// Phase 23): an administrator's PUT and a provider's SCIM request both end
// here. change runs while the row is held (store.UpdateUserGroups), so two
// requests at once both hold. What changed is on record under actor (""
// is the caller in ctx) as user.groups_changed, with what was added, what was
// removed and what is left; nothing changed writes nothing.
//
// What happens to a session already open is decided here, for every caller:
// a session through a target the person no longer reaches is ended, and one
// through a target they still reach by something else stays. The reach is
// read before and after and compared, so the rule holds whichever way a
// change cuts: leaving a group a grant names, or joining one a deny rule
// names.
func (s *Server) changeGroups(ctx context.Context, actor string, u *store.User, change func(current []string) []string) (before, after []string, err error) {
	reachBefore := s.sessionTargets(ctx, u)
	before, after, err = s.store.UpdateUserGroups(ctx, u.ID, change)
	if err != nil {
		return nil, nil, err
	}
	// The change is made: its record and the sessions it ends must not
	// depend on the caller staying connected (the review of 2026-12-16).
	ctx = context.WithoutCancel(ctx)
	var added, removed []string
	for _, g := range after {
		if !slices.Contains(before, g) {
			added = append(added, g)
		}
	}
	for _, g := range before {
		if !slices.Contains(after, g) {
			removed = append(removed, g)
		}
	}
	if len(added) == 0 && len(removed) == 0 {
		return before, after, nil
	}
	// The name is a row's, validated when it was made; a group's may hold
	// spaces, so the lists are quoted.
	detail := "user:" + u.Username
	if len(added) > 0 {
		detail += " added:" + auditField(strings.Join(added, ";"), 512)
	}
	if len(removed) > 0 {
		detail += " removed:" + auditField(strings.Join(removed, ";"), 512)
	}
	detail += " groups:" + auditField(strings.Join(after, ";"), 512)
	if actor == "" {
		s.audit(ctx, "user.groups_changed", detail)
	} else {
		_ = s.auditAs(ctx, actor, "user.groups_changed", detail)
	}
	u.Groups = after
	s.endSessionsOutOfReach(ctx, actor, u, reachBefore)
	return before, after, nil
}

// ChangeUserGroups is changeGroups for the agent broker pam-server runs
// (the review of 2026-12-16): its console changes an administrator's,
// approver's or auditor's groups through here, so the change is recorded
// once and what it takes out of reach is ended, as on the server's console.
func (s *Server) ChangeUserGroups(ctx context.Context, actor string, id int64, change func(current []string) []string) (before, after []string, err error) {
	u, err := s.store.GetUser(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if !groupsHolder(u) {
		return nil, nil, fmt.Errorf("a group is of people: an agent holds none")
	}
	return s.changeGroups(ctx, actor, u, change)
}

// sessionTargets is the names of the targets u reaches now, as the connect
// gates would decide for them: nil when no live session could be ended (no
// registry), or when the reach cannot be read, which ends nothing.
func (s *Server) sessionTargets(ctx context.Context, u *store.User) map[string]bool {
	if s.sessions == nil {
		return nil
	}
	p, err := s.resolver.PrincipalForRole(ctx, u.Username, u.Role)
	if err != nil {
		return nil // a role that no longer resolves signs nobody in
	}
	row, err := s.store.GetUser(ctx, u.ID)
	if err != nil {
		return nil
	}
	logins, err := s.store.ListSessions(ctx)
	if err != nil {
		return nil
	}
	p.Groups = auth.CanonicalGroups(row.Groups, row.SignInGroups, signedInGroups(logins, row.Username))
	reaches, err := auth.ReachableTargets(ctx, s.store, p, s.rt().ungated)
	if err != nil {
		return nil
	}
	out := make(map[string]bool, len(reaches))
	for _, r := range reaches {
		out[r.Target.Name] = true
	}
	return out
}

// endSessionsOutOfReach ends u's live sessions through the targets they
// reached before a change to their groups and do not reach after it, on every
// replica, and records it once.
func (s *Server) endSessionsOutOfReach(ctx context.Context, actor string, u *store.User, before map[string]bool) {
	if s.sessions == nil || before == nil {
		return
	}
	now := s.sessionTargets(ctx, u)
	if now == nil {
		s.log.Error("could not read a person's reach after their groups changed; no session was ended", "user", u.Username)
		return
	}
	lost, killed := 0, 0
	for name := range before {
		if !now[name] {
			lost++
			killed += s.sessions.KillByActorTarget(u.Username, name)
		}
	}
	if lost == 0 {
		return
	}
	// killed_here is this replica's count: the kill is sent to every replica,
	// so none here does not mean none anywhere (killUserSessions).
	detail := fmt.Sprintf("user:%s targets:%d killed_here:%d reason:groups-changed", u.Username, lost, killed)
	if actor == "" {
		s.audit(ctx, "session.killed", detail)
	} else {
		_ = s.auditAs(ctx, actor, "session.killed", detail)
	}
}

// setUserGroups implements PUT /api/users/{id}/groups (PAMv2's Phase 23): an
// administrator says which groups are on a person's row. Until this phase
// they were written once, when the agents' console created the person, and
// nothing changed them after.
//
// The list replaces the row's. A group that leaves the row also leaves what
// the person's last sign-in asserted and their open sign-ins, so it ends at
// the next request; the provider's word counts again at their next sign-in.
// Whoever holds manage_users without being an administrator may change only
// the groups they are in themselves, as when a person is created: a group is
// what a grant names and what a rule's `approvers:` admits.
func (s *Server) setUserGroups(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in struct {
		Groups *[]string `json:"groups"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Groups == nil {
		// An omitted list is not "no groups": clearing is asked for by name.
		writeError(w, http.StatusUnprocessableEntity, `groups is required; send [] to take every group from the row`)
		return
	}
	want, err := s.rowGroups(r.Context(), *in.Groups)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if !groupsHolder(u) {
		writeError(w, http.StatusUnprocessableEntity, "a group is of people: an agent holds none")
		return
	}
	if !s.mayManageUser(w, r, u, "groups", "change the groups of") {
		return
	}
	p := principalFrom(r.Context())
	// A delegate does not change their own groups. The groups they may give
	// are the ones they are in now, sign-in included, and a group the
	// directory asserts only at sign-in, written onto their own row, would
	// outlive the directory's word (the review of 2026-12-16).
	if !p.IsAdmin() && strings.EqualFold(p.Name, u.Username) {
		s.audit(r.Context(), "authz.denied", "user:"+u.Username+" reason:own-groups")
		writeError(w, http.StatusForbidden, "you cannot change your own groups: an administrator can")
		return
	}
	notHeld := ""
	_, after, err := s.changeGroups(r.Context(), "", u, func(current []string) []string {
		if !p.IsAdmin() {
			for _, g := range slices.Concat(current, want) {
				if slices.Contains(current, g) != slices.Contains(want, g) && !slices.Contains(p.Groups, g) {
					notHeld = g
					return current
				}
			}
		}
		return want
	})
	if err != nil {
		storeError(w, err)
		return
	}
	if notHeld != "" {
		s.audit(r.Context(), "authz.denied", "user:"+u.Username+" reason:group-not-held group:"+auditField(notHeld, 128))
		writeError(w, http.StatusForbidden, "cannot give or take a group you are not in: "+notHeld)
		return
	}
	u.Groups = after
	writeJSON(w, http.StatusOK, u)
}
