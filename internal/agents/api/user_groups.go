package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// roleNamed reports a group name that is a role's: a policy rule's
// `approvers:` admits roles and groups in one list, so a group called
// "approver" would read there as the role, and a group gives no role
// (PAMv2's Phase 23). The server refuses the same names, and a profile's.
func roleNamed(group string) bool {
	switch group {
	case "admin", "approver", "auditor", "user", "agent":
		return true
	}
	return false
}

// setUserGroups implements PUT /api/users/{id}/groups (PAMv2's Phase 23): the
// groups on a person's row, which a rule's `approvers:` admits, changed after
// the person is made. Until this phase they were written once, at creation.
//
// It changes the people this console provisions: administrators, approvers
// and auditors. Somebody who connects to targets is the server's console's to
// change (its PUT /api/users/{id}/groups), because there a group is reach,
// and a session open through a target no longer reached has to be ended.
//
// As at creation, whoever holds manage_users without being an administrator
// gives and takes only the groups they are in. A group taken from the row
// also leaves the person's sign-ins (store.UpdateUserGroups), so they stop
// being admitted by it at their next request.
func (s *Server) setUserGroups(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var in struct {
		Groups *[]string `json:"groups"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Groups == nil {
		writeError(w, http.StatusBadRequest, "groups is required; send [] to take every group from the row")
		return
	}
	var want []string
	for _, g := range *in.Groups {
		if !slices.Contains(want, g) {
			want = append(want, g)
		}
	}
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	var u *store.User
	for i := range users {
		if users[i].ID == id {
			u = &users[i]
		}
	}
	if u == nil {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if _, err := store.ParseHumanRole(u.Role); err != nil {
		writeError(w, http.StatusBadRequest, "this console changes the groups of administrators, approvers and auditors; this person's are changed in the server's console")
		return
	}
	p := principalFrom(r.Context())
	if !s.mayGrant(w, r, p, u.Role, nil, "change the groups of") {
		return
	}
	// Decided while the row is held, on the row as it is then: a name that
	// is added passes the naming rule and is not a role's, and a name that
	// changes hands is one the caller holds, unless they are an
	// administrator. A name already on the row stays as it is written: the
	// server and a provider give names this console would not.
	refusal, notHeld := "", ""
	update := s.store.UpdateUserGroups
	if s.opts.ServerGroups != nil {
		// pam-server: the server's changeGroups, which records the change and
		// ends what it takes out of reach (an administrator's reach depends
		// on groups too: a deny rule, a personal safe).
		update = func(ctx context.Context, id int64, change func([]string) []string) ([]string, []string, error) {
			return s.opts.ServerGroups(ctx, p.Name, id, change)
		}
	}
	before, after, err := update(r.Context(), id, func(current []string) []string {
		for _, g := range want {
			if slices.Contains(current, g) {
				continue
			}
			if !nameRE.MatchString(g) {
				refusal = "group names must match ^[a-z0-9][a-z0-9-]{0,62}$"
				return current
			}
			if roleNamed(g) {
				refusal = "a group gives no role: " + g + " is a role's name"
				return current
			}
		}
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
	switch {
	case err != nil:
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot change groups"))
		return
	case refusal != "":
		writeError(w, http.StatusBadRequest, refusal)
		return
	case notHeld != "":
		s.audit(r.Context(), p.Name, "auth.denied", "reason:group-not-held group:"+broker.Field(notHeld, 128))
		writeError(w, http.StatusForbidden, "cannot give or take a group you are not in: "+notHeld)
		return
	}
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
	if len(added)+len(removed) > 0 && s.opts.ServerGroups == nil { // the server records its own
		// The same row the server writes for the same change.
		detail := "user:" + u.Username
		if len(added) > 0 {
			detail += " added:" + broker.Field(strings.Join(added, ";"), 512)
		}
		if len(removed) > 0 {
			detail += " removed:" + broker.Field(strings.Join(removed, ";"), 512)
		}
		s.audit(r.Context(), p.Name, "user.groups_changed", detail+" groups:"+broker.Field(strings.Join(after, ";"), 512))
	}
	u.Groups = after
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "changed": fmt.Sprintf("+%d -%d", len(added), len(removed))})
}
