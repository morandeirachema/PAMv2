package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

type userIn struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	// IPAllowlist optionally restricts this user to a comma-separated set of
	// CIDR blocks (Phase 118), e.g. "10.0.0.0/8, 192.168.1.0/24". Empty (the
	// default) means unrestricted.
	IPAllowlist string `json:"ip_allowlist,omitempty"`
	// DeviceFingerprint optionally binds this user to one enrolled
	// client-certificate fingerprint (Phase 133), checked against
	// PAM_DEVICE_HEADER's value at HTTP authz time. Empty (the default)
	// means unbound.
	DeviceFingerprint string `json:"device_fingerprint,omitempty"`
	// SlackUserID optionally links this user to one Slack member ID (Phase
	// 236, e.g. "U0123456789"), the only way a Slack button click can decide
	// an access request as this user. Empty (the default) means the user
	// cannot decide from Slack.
	SlackUserID string `json:"slack_user_id,omitempty"`
	// Manager optionally names this user's direct manager, a local username
	// (Phase 256) — the one approver a "manager" tier of an approval chain
	// accepts. Empty means none.
	Manager string `json:"manager,omitempty"`
	// TokenTTLHours, when > 0, bounds the minted token's life (Phase 242);
	// 0 (the default) uses the deployment's PAM_USER_TOKEN_TTL_HOURS, which
	// itself defaults to "never expires".
	TokenTTLHours int `json:"token_ttl_hours,omitempty"`
}

// tokenExpiry resolves a minted token's expiry from the request's own TTL,
// else the deployment default, else never (nil). A negative request TTL is
// refused by the caller before this is reached.
func (s *Server) tokenExpiry(ttlHours int) *time.Time {
	ttl := s.userTokenTTL
	if ttlHours > 0 {
		ttl = time.Duration(ttlHours) * time.Hour
	}
	if ttl <= 0 {
		return nil
	}
	t := time.Now().Add(ttl).UTC()
	return &t
}

// maxSlackUserIDLen bounds a linked Slack member ID. Real ids are "U" or
// "W" followed by 8–10 alphanumerics; this is a sanity cap, not a format
// check, so an enterprise-grid or future id shape is not refused.
const maxSlackUserIDLen = 64

// validSlackUserID refuses a member id that could not be one: too long, or
// carrying whitespace/control characters that an audit detail or a lookup
// key must never contain.
func validSlackUserID(w http.ResponseWriter, id string) bool {
	if len(id) > maxSlackUserIDLen {
		writeError(w, http.StatusUnprocessableEntity, "slack_user_id is too long")
		return false
	}
	for _, c := range id {
		if c <= ' ' || c == 0x7f {
			writeError(w, http.StatusUnprocessableEntity, "slack_user_id must not contain whitespace or control characters")
			return false
		}
	}
	return true
}

// maxDeviceFingerprintLen bounds the enrolled fingerprint's stored length.
// There is no single canonical format across reverse proxies (a SHA-1 hex
// digest is 40 chars, SHA-256 is 64, some inject colon separators), so this
// is a sanity cap against an abusive value, not a format check.
const maxDeviceFingerprintLen = 256

// createUser mints a new local identity and returns its access token exactly
// once. Only the token's SHA-256 is stored; the plaintext is never persisted.
func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var in userIn
	if !readJSON(w, r, &in) {
		return
	}
	// The role is a built-in role or an existing custom profile (Phase 12).
	grantCaps, err := s.capsForGrant(r.Context(), in.Role)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, `role must be a built-in role (admin|user|auditor|approver) or an existing profile`)
		return
	}
	// You cannot mint a user more capable than yourself (privilege-escalation
	// guard for delegated user-admins). The bootstrap/break-glass admin holds
	// every capability and so is unconstrained.
	if !principalFrom(r.Context()).Covers(grantCaps) {
		writeError(w, http.StatusForbidden, "cannot assign a role or profile with capabilities you do not hold")
		return
	}
	if !checkPersonName(w, "username", in.Username) {
		return
	}
	if err := auth.ValidateCIDRList(in.IPAllowlist); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if len(in.DeviceFingerprint) > maxDeviceFingerprintLen {
		writeError(w, http.StatusUnprocessableEntity, "device_fingerprint is too long")
		return
	}
	if !validSlackUserID(w, in.SlackUserID) {
		return
	}
	if !s.validManager(w, r, in.Manager, in.Username) {
		return
	}
	if in.TokenTTLHours < 0 {
		writeError(w, http.StatusUnprocessableEntity, "token_ttl_hours must be >= 0")
		return
	}
	token, err := generateToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	u := store.User{Username: personName(in.Username), Role: in.Role, IPAllowlist: in.IPAllowlist, DeviceFingerprint: in.DeviceFingerprint, SlackUserID: in.SlackUserID, Manager: personName(in.Manager), TokenHash: hashHex(token), TokenExpiresAt: s.tokenExpiry(in.TokenTTLHours)}
	if err := s.createLocalUser(r.Context(), &u); err != nil {
		storeError(w, err)
		return
	}
	createDetail := fmt.Sprintf("%s role:%s", u.Username, u.Role)
	if u.IPAllowlist != "" {
		createDetail += " ip_allowlist:" + auditField(u.IPAllowlist, 128)
	}
	if u.DeviceFingerprint != "" {
		createDetail += " device_fingerprint:" + auditField(u.DeviceFingerprint, 128)
	}
	if u.SlackUserID != "" {
		createDetail += " slack_user_id:" + auditField(u.SlackUserID, 64)
	}
	if u.TokenExpiresAt != nil {
		createDetail += " token_expires:" + u.TokenExpiresAt.Format(time.RFC3339)
	}
	s.audit(r.Context(), "user.create", createDetail)
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":                 u.ID,
		"username":           u.Username,
		"role":               u.Role,
		"ip_allowlist":       u.IPAllowlist,
		"device_fingerprint": u.DeviceFingerprint,
		"slack_user_id":      u.SlackUserID,
		"token_expires_at":   u.TokenExpiresAt,
		"token":              token, // shown once; store it now
	})
}

// lockUser places an administrator's lock on a user (Phase 242): the
// identity stops resolving at once — its token, any login session minted for
// it, a Slack click as it — and its live sessions are cut, exactly as SCIM
// deactivation cuts them. A reason is mandatory (it is what the audit trail
// and the console show); until is optional (RFC 3339, in the future) and
// lifts the lock by itself. A caller cannot lock themselves out: locking the
// identity making the call is refused, so the last administrator cannot
// strand the deployment by accident.
func (s *Server) lockUser(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in struct {
		Reason string     `json:"reason"`
		Until  *time.Time `json:"until,omitempty"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	switch {
	case in.Reason == "":
		writeError(w, http.StatusUnprocessableEntity, "reason is required")
		return
	case len(in.Reason) > 200:
		writeError(w, http.StatusUnprocessableEntity, "reason is too long")
		return
	case in.Until != nil && !in.Until.After(time.Now()):
		writeError(w, http.StatusUnprocessableEntity, "until must be in the future")
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if auth.SamePerson(u.Username, actorFrom(r.Context())) {
		writeError(w, http.StatusForbidden, "you cannot lock your own identity")
		return
	}
	if !s.mayManageUser(w, r, u, "lock", "lock") {
		return
	}
	if err := s.store.SetUserLock(r.Context(), id, in.Reason, in.Until); err != nil {
		storeError(w, err)
		return
	}
	detail := fmt.Sprintf("%s reason:%s", u.Username, auditField(in.Reason, 200))
	if in.Until != nil {
		detail += " until:" + in.Until.UTC().Format(time.RFC3339)
	}
	s.audit(r.Context(), "user.lock", detail)
	// The lock must actually cut access, not just change a flag: every login
	// session is revoked and every live proxied session is killed, the same
	// path a role change or SCIM deactivation takes.
	s.cutUserAccess(r.Context(), u.Username, "locked")
	u.LockedReason = in.Reason
	u.LockedUntil = nil
	if in.Until != nil {
		t := in.Until.UTC()
		u.LockedUntil = &t
	}
	writeJSON(w, http.StatusOK, u)
}

// unlockUser clears an administrator's lock (Phase 242). Nothing is
// re-issued: the user's token resolves again by itself; login sessions cut
// by the lock stay cut and are re-minted by logging in.
func (s *Server) unlockUser(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if !s.mayManageUser(w, r, u, "unlock", "unlock") {
		return
	}
	if err := s.store.SetUserLock(r.Context(), id, "", nil); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "user.unlock", u.Username)
	u.LockedReason, u.LockedUntil = "", nil
	writeJSON(w, http.StatusOK, u)
}

// rotateUserToken mints a fresh access token for a user (Phase 242),
// returned once, and invalidates the old one at the same instant — the only
// way to renew an expired or expiring token without delete + re-mint, which
// would lose the row's grants, links and history. Everything the old token
// authenticated is cut (login sessions, live proxied sessions), and so is
// everything it could make that signs the person in without it (their
// personal tokens, their keys for the SSH proxy), because a rotation is what
// an operator reaches for when the old token may be in the wrong hands. The
// expiry follows token_ttl_hours, else the deployment default, else never.
func (s *Server) rotateUserToken(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in struct {
		TokenTTLHours int `json:"token_ttl_hours,omitempty"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, &in) {
		return
	}
	if in.TokenTTLHours < 0 {
		writeError(w, http.StatusUnprocessableEntity, "token_ttl_hours must be >= 0")
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	// The same privilege-escalation guard createUser and updateUser apply
	// (Phase 248). A rotation hands the caller a WORKING token for this
	// identity, so without it a delegated user-admin — a custom profile
	// carrying manage_users and nothing else — could mint itself an
	// administrator's token and present it as its own key. Checked before
	// anything is written, so a refused rotation leaves the victim's token
	// working.
	if !s.mayManageUser(w, r, u, "rotate", "rotate the token of") {
		return
	}
	token, err := generateToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	exp := s.tokenExpiry(in.TokenTTLHours)
	if err := s.store.RotateUserToken(r.Context(), id, hashHex(token), exp); err != nil {
		storeError(w, err)
		return
	}
	detail := u.Username
	if exp != nil {
		detail += " token_expires:" + exp.Format(time.RFC3339)
	}
	s.audit(r.Context(), "user.token_rotate", detail)
	s.cutUserAccess(r.Context(), u.Username, "token-rotated")
	// What the old token could make stands on its own and is cut too: a
	// personal token and a key registered for the SSH proxy each sign this
	// person in without it. A rotation is for a token that may be in the
	// wrong hands, and those hands could have made either (audit of
	// 2026-12-12: both outlived the rotation).
	s.endStandingSignIns(r.Context(), u.Username, "token-rotated")
	writeJSON(w, http.StatusOK, map[string]any{
		"id":               u.ID,
		"username":         u.Username,
		"token_expires_at": exp,
		"token":            token, // shown once; store it now
	})
}

// listUsers returns a page of the local users (?limit=&after=); token hashes
// are never serialized.

// updateUser changes a user's role/profile and, optionally, IP allowlist in
// place, so a promotion or demotion no longer means delete + re-mint (which
// would revoke the token). The same privilege-escalation guard as createUser
// applies: you cannot assign capabilities you do not hold. The username and
// token are immutable. IPAllowlist is a *string so a caller can distinguish
// "omitted, leave it alone" (nil) from "explicitly clear it" (a pointer to
// "") — unlike Role, which every caller already sends every time (an omitted
// Role fails capsForGrant loudly), silently treating an omitted IPAllowlist
// as "clear the restriction" would be a security-relevant field failing open
// on a caller that simply didn't know about it.
func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in struct {
		Role              string  `json:"role"`
		IPAllowlist       *string `json:"ip_allowlist"`
		DeviceFingerprint *string `json:"device_fingerprint"`
		SlackUserID       *string `json:"slack_user_id"`
		Manager           *string `json:"manager"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	grantCaps, err := s.capsForGrant(r.Context(), in.Role)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, `role must be a built-in role (admin|user|auditor|approver) or an existing profile`)
		return
	}
	if !principalFrom(r.Context()).Covers(grantCaps) {
		writeError(w, http.StatusForbidden, "cannot assign a role or profile with capabilities you do not hold")
		return
	}
	if in.IPAllowlist != nil {
		if err := auth.ValidateCIDRList(*in.IPAllowlist); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	if in.DeviceFingerprint != nil && len(*in.DeviceFingerprint) > maxDeviceFingerprintLen {
		writeError(w, http.StatusUnprocessableEntity, "device_fingerprint is too long")
		return
	}
	if in.SlackUserID != nil && !validSlackUserID(w, *in.SlackUserID) {
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	// The identity as it is NOW must be within the caller's reach too, not
	// only the role being assigned (Phase 290).
	if !s.mayManageUser(w, r, u, "update", "update") {
		return
	}
	// The Slack link goes FIRST because it is the one field whose store
	// write can fail for a reason the caller caused (409: another user
	// already claims that member id). Writing the role before it meant a
	// 409 left the role — and cutUserAccess — already applied, a half-done
	// update answered with an error (Phase 238 review finding); now nothing
	// has changed when the conflict is reported.
	if in.SlackUserID != nil {
		if err := s.store.UpdateUserSlackUserID(r.Context(), id, *in.SlackUserID); err != nil {
			storeError(w, err)
			return
		}
	}
	if err := s.store.UpdateUserRole(r.Context(), id, in.Role); err != nil {
		storeError(w, err)
		return
	}
	if u.Role != in.Role {
		// A session carries the role it was minted with, so the old role would
		// otherwise keep acting through it until it expired (2026-08-27 audit).
		s.cutUserAccess(r.Context(), u.Username, "role-changed")
	}
	auditDetail := fmt.Sprintf("%s role:%s->%s", u.Username, u.Role, in.Role)
	if in.IPAllowlist != nil {
		if err := s.store.UpdateUserIPAllowlist(r.Context(), id, *in.IPAllowlist); err != nil {
			storeError(w, err)
			return
		}
		auditDetail += fmt.Sprintf(" ip_allowlist:%s->%s", auditField(u.IPAllowlist, 128), auditField(*in.IPAllowlist, 128))
		u.IPAllowlist = *in.IPAllowlist
	}
	if in.DeviceFingerprint != nil {
		if err := s.store.UpdateUserDeviceFingerprint(r.Context(), id, *in.DeviceFingerprint); err != nil {
			storeError(w, err)
			return
		}
		auditDetail += fmt.Sprintf(" device_fingerprint:%s->%s", auditField(u.DeviceFingerprint, 128), auditField(*in.DeviceFingerprint, 128))
		u.DeviceFingerprint = *in.DeviceFingerprint
	}
	if in.Manager != nil {
		if !s.validManager(w, r, *in.Manager, u.Username) {
			return
		}
		// A manager is a person, kept in the one spelling (Phase 9).
		*in.Manager = personName(*in.Manager)
		if err := s.store.UpdateUserManager(r.Context(), id, *in.Manager); err != nil {
			storeError(w, err)
			return
		}
		auditDetail += fmt.Sprintf(" manager:%s->%s", auditField(u.Manager, 64), auditField(*in.Manager, 64))
		u.Manager = *in.Manager
	}
	if in.SlackUserID != nil {
		auditDetail += fmt.Sprintf(" slack_user_id:%s->%s", auditField(u.SlackUserID, 64), auditField(*in.SlackUserID, 64))
		u.SlackUserID = *in.SlackUserID
	}
	s.audit(r.Context(), "user.update", auditDetail)
	u.Role = in.Role
	writeJSON(w, http.StatusOK, u)
}

// deleteUser removes a user by id, suspends every agent identity that human
// owned, and audits both.
//
// The user row is read BEFORE the delete because the agent keys are keyed on the
// owner's username, which the row is the only source of — after the delete there
// is nothing left to look it up from.
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	if !s.mayManageUser(w, r, u, "delete", "delete") {
		return
	}
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "user.delete", strconv.FormatInt(id, 10))
	s.cutUserAccess(r.Context(), u.Username, "user-deleted")
	// The agents this person owns are the agent broker's since PAMv2's Phase
	// 5: it stops an agent whose owner is gone, at the agent's next call.
	w.WriteHeader(http.StatusNoContent)
}

// revokeLoginSessions force-invalidates every active login session for a username
// — the admin control missing for directory (AD/SSO) logins, which create session
// rows rather than user rows and so survive a directory disable until they expire.
func (s *Server) revokeLoginSessions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !checkName(w, "username", in.Username) {
		return
	}
	// Sessions are a person's under the canonical name (Phase 9).
	in.Username = personName(in.Username)
	all, err := s.store.ListSessions(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	var logins []store.Session
	for _, x := range all {
		if x.Username == in.Username {
			logins = append(logins, x)
		}
	}
	// The local account of that name, if any, is ended too — its target
	// sessions are killed below — so it is judged with the logins.
	var held []string
	if u, uerr := s.store.GetUserByUsername(r.Context(), in.Username); uerr == nil {
		held = append(held, u.Role)
	} else if !errors.Is(uerr, store.ErrNotFound) {
		storeError(w, uerr)
		return
	}
	if !s.mayEndLogins(w, r, in.Username, logins, held...) {
		return
	}
	n, err := s.store.DeleteSessionsByUsername(r.Context(), in.Username)
	if err != nil {
		storeError(w, err)
		return
	}
	// Revoking a login cuts the user off entirely — also terminate any in-flight
	// proxied target sessions they hold, not just their login tokens.
	killed := s.killUserSessions(r.Context(), in.Username, "login-revoked")
	// And the directory groups PAMv2 put them in (PAMv2's Phase 33).
	s.endDirectoryGroups(r.Context(), in.Username, "login-revoked")
	// Cut off entirely: the browsers remembered as having proved their second
	// factor, and the personal tokens they minted, are sign-ins too (audit of
	// 2026-12-10: both outlived the revocation).
	// A key registered for the SSH proxy is a third (audit of 2026-12-12: it
	// outlived the revocation, and an account that was taken over could have
	// registered one).
	forgotten := s.forgetRememberedBrowsers(r.Context(), in.Username)
	tokens, keys := s.endStandingSignIns(r.Context(), in.Username, "login-revoked")
	s.audit(r.Context(), "session.revoked", fmt.Sprintf("user:%s sessions:%d killed:%d remembered:%d tokens:%d ssh_keys:%d", in.Username, n, killed, forgotten, tokens, keys))
	writeJSON(w, http.StatusOK, map[string]any{"username": in.Username, "revoked": n, "killed": killed, "remembered_forgotten": forgotten, "tokens_revoked": tokens, "ssh_keys_removed": keys})
}

// loginScopeName is a login session's scope as an audit detail shows it: the
// empty scope of a full login is spelled out, because an empty value in a
// `key:value` trail reads as a field that was lost.
func loginScopeName(scope string) string {
	if scope == "" {
		return "full"
	}
	return scope
}

// revokeLoginSession ends ONE login session, by the id an administrator sees
// in GET /api/login-sessions (Phase 294).
//
// The route beside it revokes every login of a username and cuts their live
// target sessions too: it is the "this account is compromised" control. This
// one is the smaller thing that was missing — one stolen laptop, one browser
// extension token, one login from an address nobody recognises — and it
// deliberately does NOT kill the user's proxied sessions: those authenticate
// at the proxy on their own and are not tied to a portal login, so ending
// them here would punish the logins that were left alone. Use the username
// route when the person, not the login, is the problem.
func (s *Server) revokeLoginSession(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	all, err := s.store.ListSessions(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	var target *store.Session
	for i := range all {
		if all[i].ID == id {
			target = &all[i]
			break
		}
	}
	if target == nil {
		storeError(w, store.ErrNotFound)
		return
	}
	if !s.mayEndLogins(w, r, target.Username, []store.Session{*target}) {
		return
	}
	sess, err := s.store.DeleteSessionByID(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "session.revoked",
		fmt.Sprintf("user:%s login:%d scope:%s", sess.Username, sess.ID, loginScopeName(sess.Scope)))
	writeJSON(w, http.StatusOK, map[string]any{"id": sess.ID, "username": sess.Username, "revoked": 1})
}

// callerLogin returns the login session the caller is presenting, refusing a
// caller that is not using one.
//
// The self-service routes below rest on THIS ROW rather than on the
// principal's name, for two reasons. A login row can only have been minted
// for the identity that proved itself at login, so "the logins of the
// username on the row you are presenting" never depends on matching a name
// across identity sources (a local API-token user and a directory user can
// carry the same name). And a long-lived API token — the credential most
// likely to sit in a script or leak from one — cannot be used to enumerate a
// person's interactive logins or end them. The cost is that a bare token sees
// nothing here, which is right: it has no logins of its own.
//
// (Agent, application and SCIM keys never reach these routes at all: they
// authenticate on their own surfaces, not through X-API-Key.)
func (s *Server) callerLogin(w http.ResponseWriter, r *http.Request) (*store.Session, bool) {
	// An enrollment-only session exists to finish MFA setup and nothing else;
	// it does not get to inspect or end the account's real logins.
	if principalFrom(r.Context()).EnrollOnly {
		s.audit(r.Context(), "authz.denied", r.Method+" "+r.URL.Path+" reason:enroll-only-session")
		writeError(w, http.StatusForbidden, "finish MFA enrollment first")
		return nil, false
	}
	cur, err := s.store.GetSessionByTokenHash(r.Context(), hashHex(r.Header.Get("X-API-Key")))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusConflict, "this identity is not using a portal login; an API token has no login sessions")
		return nil, false
	}
	if err != nil {
		storeError(w, err)
		return nil, false
	}
	return cur, true
}

// myLoginSession is one of the caller's own logins, as they see it. No
// username or role: they are the caller's, and are already on /api/me.
type myLoginSession struct {
	ID        int64     `json:"id"`
	Scope     string    `json:"scope"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Remote    string    `json:"remote,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	// Current marks the login this very request was made with.
	Current bool `json:"current"`
}

// myLoginSessions lists the caller's own live logins (Phase 294), newest
// first, with the one they are using marked — the view that lets a person
// notice a login they did not make. Until now only an administrator could see
// a login at all, and nobody could see their own.
func (s *Server) myLoginSessions(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.callerLogin(w, r)
	if !ok {
		return
	}
	all, err := s.store.ListSessions(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	out := make([]myLoginSession, 0, 4)
	for _, x := range all {
		if x.Username != cur.Username {
			continue
		}
		out = append(out, myLoginSession{
			ID: x.ID, Scope: loginScopeName(x.Scope), CreatedAt: x.CreatedAt, ExpiresAt: x.ExpiresAt,
			Remote: x.Remote, UserAgent: x.UserAgent, Current: x.ID == cur.ID,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// revokeMyLoginSession ends one of the caller's OWN logins (Phase 294).
//
// An id that is not theirs answers exactly as an id that does not exist —
// 404, no audit row naming the other user — so the route cannot be used to
// learn which ids are live or whose they are. Ending the login being used is
// allowed (it is theirs); it is a logout by another name, and the response
// says so, so a client knows its own token just stopped working.
func (s *Server) revokeMyLoginSession(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	cur, ok := s.callerLogin(w, r)
	if !ok {
		return
	}
	all, err := s.store.ListSessions(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	mine := false
	for _, x := range all {
		if x.ID == id && x.Username == cur.Username {
			mine = true
			break
		}
	}
	if !mine {
		storeError(w, store.ErrNotFound)
		return
	}
	// Ids are never reused, so the row deleted is the row just judged to be
	// the caller's; a concurrent revocation of it simply makes this a 404.
	sess, err := s.store.DeleteSessionByID(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "session.revoked",
		fmt.Sprintf("user:%s login:%d scope:%s by:self", sess.Username, sess.ID, loginScopeName(sess.Scope)))
	writeJSON(w, http.StatusOK, map[string]any{"id": sess.ID, "revoked": 1, "current": sess.ID == cur.ID})
}

// cutUserAccess ends every way a username can still act once its account has
// been deleted, deactivated or re-roled: the login-session rows the resolver
// turns into principals — a browser-extension token lives for
// PAM_EXTENSION_TOKEN_TTL_HOURS, a viewer token for seconds, a directory
// login for its TTL — and its live proxied sessions. Until the 2026-08-27
// audit none of those write paths did this: a deleted or SCIM-deactivated
// user kept a working extension token until it expired, and a re-roled user
// kept the old role's sessions. The resolver now also refuses a session whose
// local row is inactive (defence in depth), but a deleted row cannot be
// consulted and a role change is not a deactivation, so the sessions are cut
// here, at the write, the way POST /api/login-sessions/revoke always could.
//
// Never reported to the caller as a failure: the account change has already
// happened and must not be reversed by a follow-up problem. A failed revoke is
// logged and audited so a half-finished offboarding is visible.
func (s *Server) cutUserAccess(ctx context.Context, username, reason string) {
	n, err := s.store.DeleteSessionsByUsername(ctx, username)
	if err != nil {
		s.log.Error("could not revoke login sessions", "user", username, "reason", reason, "err", err)
		s.audit(ctx, "session.revoke_failed", fmt.Sprintf("user:%s reason:%s", username, reason))
		return
	}
	killed := s.killUserSessions(ctx, username, reason)
	forgotten := s.forgetRememberedBrowsers(ctx, username)
	s.audit(ctx, "session.revoked", fmt.Sprintf("user:%s sessions:%d killed:%d reason:%s remembered:%d", username, n, killed, reason, forgotten))
	// A person whose access is cut leaves the directory groups PAMv2 put
	// them in, at once (PAMv2's Phase 33).
	if directoryGroupCut[reason] {
		s.endDirectoryGroups(ctx, username, reason)
	}
}

// signInStateKept is how long an expired rescue or personal token stays
// listed, expired, before the sweep removes it.
const signInStateKept = 30 * 24 * time.Hour

// forgetRememberedBrowsers forgets the browsers remembered as having proved
// username's second factor, and says how many. Best effort, as the cut it
// follows: a failure is logged.
func (s *Server) forgetRememberedBrowsers(ctx context.Context, username string) int64 {
	name := auth.CanonicalName(username)
	forgotten, err := s.store.ForgetMFA(ctx, name)
	if err != nil {
		s.log.Error("could not forget remembered browsers", "user", name, "err", err)
	}
	return forgotten
}

// endStandingSignIns ends the credentials username made for themselves, each
// of which signs them in on its own: their personal tokens (PAMv2's Phase 11)
// and the keys they registered for the SSH proxy (Phase 12). It says how many
// of each, and records each under reason. Best effort, as the cut it follows:
// a failure is logged.
func (s *Server) endStandingSignIns(ctx context.Context, username, reason string) (tokens, keys int) {
	name := auth.CanonicalName(username)
	if name == "" {
		// The two lists below read "" as everyone.
		return 0, 0
	}
	mine, err := s.store.ListPersonalTokens(ctx, name)
	if err != nil {
		s.log.Error("could not list personal tokens to revoke", "user", name, "err", err)
	}
	for _, t := range mine {
		if err := s.store.DeletePersonalToken(ctx, t.ID); err == nil {
			tokens++
			s.audit(ctx, "token.revoke", fmt.Sprintf("token:%d user:%s name:%s reason:%s", t.ID, auditField(name, 128), auditField(t.Name, 128), reason))
		}
	}
	theirs, err := s.store.ListSSHLoginKeys(ctx, name)
	if err != nil {
		s.log.Error("could not list SSH sign-in keys to remove", "user", name, "err", err)
	}
	for _, k := range theirs {
		if err := s.store.DeleteSSHLoginKey(ctx, k.ID, k.Username); err == nil {
			keys++
			s.audit(ctx, "ssh_key.remove", fmt.Sprintf("user:%s id:%d key:%s reason:%s", auditField(name, 128), k.ID, auditField(k.Fingerprint, 128), reason))
		}
	}
	return tokens, keys
}

// killUserSessions terminates every live proxied session an actor holds (via the
// shared session registry) and audits it. Returns how many were killed; a no-op
// when no registry is wired. Note: the registry is per-replica, so in an HA
// deployment this cuts sessions on this replica only.
func (s *Server) killUserSessions(ctx context.Context, username, reason string) int {
	if s.sessions == nil {
		return 0
	}
	killed := s.sessions.KillByActor(username)
	// Audited unconditionally. The count is what THIS replica killed, but the kill
	// is broadcast cluster-wide, so killed == 0 routinely means "the sessions are on
	// another replica" rather than "there was nothing to cut" — and recording only
	// the non-zero case left the most consequential HA outcome, a termination that
	// took effect elsewhere, with no evidence on the deciding side. The applying
	// replica records session.kill via:bus; this is the intent half.
	s.audit(ctx, "session.killed", fmt.Sprintf("user:%s killed_here:%d reason:%s", username, killed, reason))
	return killed
}

// mayManageUser reports whether the caller may act on an existing identity:
// it must hold every capability that identity holds. verb names the action in
// the audit row (reason:<verb>-beyond-caps) and phrase in the refusal. A built-in administrator always may — also
// when the identity's profile no longer resolves, which nobody else can judge
// and which must not leave the row unmanageable.
//
// rotateUserToken has applied this rule since Phase 248, because a rotation
// hands the caller a working token. The other writes did not (Phase 290): a
// delegated user-admin — a custom profile carrying manage_users and little
// else — could demote an administrator to a role it did cover (updateUser
// checked only the NEW role), lock one out, lift a lock another administrator
// had placed, or delete one. None of those is an escalation, and the
// bootstrap key recovers from each; they are still a lesser identity
// overruling a greater one, which is what the guard at mint time exists to
// prevent. Writes the 403 and audits authz.denied itself.
func (s *Server) mayManageUser(w http.ResponseWriter, r *http.Request, u *store.User, verb, phrase string) bool {
	p := principalFrom(r.Context())
	if p.IsAdmin() {
		return true
	}
	if caps, err := s.capsForGrant(r.Context(), u.Role); err == nil && p.Covers(caps) {
		return true
	}
	s.audit(r.Context(), "authz.denied", "user:"+u.Username+" reason:"+verb+"-beyond-caps")
	writeError(w, http.StatusForbidden, "cannot "+phrase+" an identity whose capabilities you do not hold")
	return false
}

// mayEndLogins is mayManageUser for the login routes (Phase 308): the caller
// may end these logins only if it holds every capability they carry — each
// row's role and directory-matched roles, and any further role named in held
// (the local account's, when its target sessions go too). Ending an
// administrator's logins is one more way a lesser identity overrules a
// greater one, which Phase 290 refused for lock, unlock, update and delete. A
// built-in administrator always may, also when a role no longer resolves.
//
// With NOTHING to judge — no login row and no local account, which is a
// directory user who reached the proxy directly — only a built-in
// administrator may either (Phase 310): the bulk route still kills that
// username's live target sessions, cluster-wide, and the live registry does
// not record roles. Writes the 403 and audits authz.denied itself.
func (s *Server) mayEndLogins(w http.ResponseWriter, r *http.Request, username string, logins []store.Session, held ...string) bool {
	p := principalFrom(r.Context())
	if p.IsAdmin() {
		return true
	}
	for _, l := range logins {
		held = append(held, l.Role)
		for _, role := range strings.Split(l.Roles, ",") {
			held = append(held, strings.TrimSpace(role))
		}
	}
	refuse := func(why string) bool {
		s.audit(r.Context(), "authz.denied", "user:"+username+" reason:revoke-beyond-caps")
		writeError(w, http.StatusForbidden, why)
		return false
	}
	judged := false
	for _, role := range held {
		if role == "" {
			continue
		}
		judged = true
		if caps, err := s.capsForGrant(r.Context(), role); err != nil || !p.Covers(caps) {
			return refuse("cannot end the logins of an identity whose capabilities you do not hold")
		}
	}
	if !judged {
		return refuse("this identity has no login or local account to judge its capabilities by; only an administrator may end its sessions")
	}
	return true
}

// capsForGrant resolves a built-in role name or an existing custom profile name
// to the capability set it would confer on a user, or an error if the name is
// neither. Used to bound what a caller may grant.
func (s *Server) capsForGrant(ctx context.Context, name string) (auth.CapSet, error) {
	if role, err := auth.ParseRole(name); err == nil {
		return role.CapabilitySet(), nil
	}
	prof, err := s.store.GetProfile(ctx, name)
	if err != nil {
		return nil, err
	}
	return auth.ParseCapabilities(prof.Capabilities)
}

// validManager accepts an empty manager, or an existing local user other
// than the identity itself (Phase 256). It writes the 422 itself.
func (s *Server) validManager(w http.ResponseWriter, r *http.Request, manager, self string) bool {
	if manager == "" {
		return true
	}
	if auth.SamePerson(manager, self) {
		writeError(w, http.StatusUnprocessableEntity, "an identity cannot be its own manager")
		return false
	}
	if _, err := s.store.GetUserByUsername(r.Context(), personName(manager)); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "manager must name an existing local user")
		return false
	}
	return true
}

// generateToken returns a new random access token with the "pamt_" prefix
// (auth.NewPersonToken, the one format both halves mint).
func generateToken() (string, error) { return auth.NewPersonToken() }

// --- live sessions (listing + kill-switch) ---

// listSessions returns the live proxy/RDP sessions, or an empty list when no
// session registry is wired.

// createLocalUser is the one way a local user row is made: by an
// administrator, by SCIM, or for a vendor. A name that an existing row already
// has, ignoring case, is a conflict. Two rows that differ only in case are two
// spellings every rule about a person would have to choose between (the store
// itself keeps names unique only exactly), and SCIM defines userName as
// case-insensitive in any case.
func (s *Server) createLocalUser(ctx context.Context, u *store.User) error {
	taken, err := s.store.ListUsersNamed(ctx, u.Username)
	if err != nil {
		return err
	}
	if len(taken) > 0 {
		return store.ErrConflict
	}
	return s.store.CreateUser(ctx, u)
}
