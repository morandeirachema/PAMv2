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

// identityResult is one user's directory reconciliation outcome.
type identityResult struct {
	Username string `json:"username"`
	Status   string `json:"status"` // active | disabled | not_in_directory | error
	Revoked  bool   `json:"revoked,omitempty"`
}

// reconcileIdentities checks every local PAMv1 user against the directory and
// **revokes (deletes) users the directory reports as disabled** — leaving absent
// (local-only) accounts in place but surfacing them as not_in_directory. With
// ?dry_run=true it reports what it would do without changing anything. Requires a
// configured directory (PAM_LDAP_URL) and CapManageUsers.
func (s *Server) reconcileIdentities(w http.ResponseWriter, r *http.Request) {
	if s.rt().directory == nil {
		writeError(w, http.StatusServiceUnavailable, "identity reconciliation requires a directory (set PAM_LDAP_URL)")
		return
	}
	dryRun := r.URL.Query().Get("dry_run") == "true"
	users, err := s.store.ListUsers(r.Context(), 0, 0)
	if err != nil {
		storeError(w, err)
		return
	}

	results := make([]identityResult, 0, len(users))
	var revoked int
	for _, u := range users {
		exists, enabled, derr := s.rt().directory.UserStatus(r.Context(), u.Username)
		switch {
		case derr != nil:
			// Never revoke on uncertainty (a transient directory error).
			results = append(results, identityResult{Username: u.Username, Status: "error"})
		case !exists:
			results = append(results, identityResult{Username: u.Username, Status: "not_in_directory"})
		case enabled:
			results = append(results, identityResult{Username: u.Username, Status: "active"})
			// The groups the person's last sign-in asserted, which their
			// personal tokens and SSH keys carry (v0.3.1), follow the
			// directory here as a live sign-in's do: what it reports now
			// replaces them. Uncertainty changes nothing.
			if !dryRun {
				s.reconcileSignInGroups(r.Context(), u)
			}
		default: // exists but disabled → revoke
			res := identityResult{Username: u.Username, Status: "disabled"}
			revoked++
			if !dryRun {
				if err := s.store.DeleteUser(r.Context(), u.ID); err == nil {
					res.Revoked = true
					s.audit(r.Context(), "user.revoked", "user:"+u.Username+" reason:directory-disabled")
					s.endDirectoryGroups(r.Context(), u.Username, "directory-disabled")
				}
			}
			results = append(results, res)
		}
	}
	// Directory (AD/SSO) logins create login-session rows, not user rows, so the
	// loop above never revokes them — a disabled directory user would otherwise
	// keep a valid session until it expires. Walk the active login sessions, and
	// for each distinct subject the directory reports disabled/absent, revoke it.
	sessRevoked, sessChecked := s.reconcileSessions(r.Context(), dryRun)

	s.audit(r.Context(), "identity.reconcile", fmt.Sprintf("checked:%d disabled:%d sessions_checked:%d sessions_revoked:%d dry_run:%t", len(users), revoked, sessChecked, sessRevoked, dryRun))
	writeJSON(w, http.StatusOK, map[string]any{
		"checked": len(users), "disabled": revoked, "dry_run": dryRun, "results": results,
		"sessions_checked": sessChecked, "sessions_revoked": sessRevoked,
	})
}

// reconcileSessions revokes active login sessions whose subject the directory
// reports disabled or absent, so a centrally-deprovisioned directory user loses
// their PAMv1 session promptly instead of at TTL expiry. Returns (revoked,
// distinctSubjectsChecked). Never revokes on a transient directory error.
func (s *Server) reconcileSessions(ctx context.Context, dryRun bool) (revoked, checked int) {
	sessions, err := s.store.ListSessions(ctx)
	if err != nil {
		return 0, 0
	}
	seen := make(map[string]bool)
	for _, sess := range sessions {
		if seen[sess.Username] {
			continue
		}
		seen[sess.Username] = true
		checked++
		exists, enabled, derr := s.rt().directory.UserStatus(ctx, sess.Username)
		if derr == nil && exists && enabled {
			// Still valid, but a group the person has left at the directory
			// must not keep admitting them until they sign in again (PAMv2's
			// Phase 16): a live sign-in that asserts a group the directory no
			// longer reports is revoked. Uncertainty revokes nothing.
			if left := s.groupsLeft(ctx, sessions, sess.Username); len(left) > 0 {
				if dryRun {
					revoked++
					continue
				}
				if n, err := s.store.DeleteSessionsByUsername(ctx, sess.Username); err == nil && n > 0 {
					revoked += n
					s.audit(ctx, "session.revoked", "user:"+sess.Username+" reason:directory-groups-changed left:"+auditField(strings.Join(left, ";"), 512))
				}
			}
			continue
		}
		if derr != nil {
			continue // uncertain: never revoke
		}
		if dryRun {
			revoked++
			continue
		}
		if n, err := s.store.DeleteSessionsByUsername(ctx, sess.Username); err == nil && n > 0 {
			revoked += n
			s.audit(ctx, "session.revoked", "user:"+sess.Username+" reason:directory-disabled")
		}
		// A disabled directory user should lose in-flight target sessions too,
		// and the directory groups PAMv2 put them in (PAMv2's Phase 33).
		s.killUserSessions(ctx, sess.Username, "directory-disabled")
		s.endDirectoryGroups(ctx, sess.Username, "directory-disabled")
	}
	return revoked, checked
}

// reconcileSignInGroups replaces u's recorded sign-in groups with what the
// directory reports now, when they differ and it can say.
func (s *Server) reconcileSignInGroups(ctx context.Context, u store.User) {
	dg, ok := s.rt().directory.(auth.DirectoryGroups)
	if !ok || len(u.SignInGroups) == 0 {
		return
	}
	now, found, err := dg.UserGroups(ctx, u.Username)
	if err != nil || !found {
		return
	}
	now = auth.CanonicalGroups(now)
	if slices.Equal(now, auth.CanonicalGroups(u.SignInGroups)) {
		return
	}
	if err := s.store.SetUserSignInGroups(ctx, u.ID, now); err == nil {
		s.audit(ctx, "user.signin_groups_changed", "user:"+u.Username+" reason:directory-groups-changed groups:"+auditField(strings.Join(now, ";"), 512))
	}
}

// groupsLeft is the groups username's live sign-ins assert that the directory
// no longer reports (PAMv2's Phase 16); nil when the directory cannot say,
// fails, or reports them all.
func (s *Server) groupsLeft(ctx context.Context, sessions []store.Session, username string) []string {
	dg, ok := s.rt().directory.(auth.DirectoryGroups)
	if !ok {
		return nil
	}
	var asserted []string
	for _, x := range sessions {
		if x.Username == username {
			asserted = auth.CanonicalGroups(asserted, x.Groups)
		}
	}
	if len(asserted) == 0 {
		return nil
	}
	now, found, err := dg.UserGroups(ctx, username)
	if err != nil || !found {
		return nil
	}
	var left []string
	for _, g := range asserted {
		if !slices.Contains(now, g) {
			left = append(left, g)
		}
	}
	return left
}
