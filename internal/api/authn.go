package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// sessionTTL is a portal login's lifetime when the deployment sets none
// (PAM_LOGIN_TTL_HOURS, PAMv2's Phase 12).
const sessionTTL = 12 * time.Hour

// loginLifetime is a portal login's lifetime: the deployment's, or 12 h.
func (s *Server) loginLifetime() time.Duration {
	if s.loginTTL > 0 {
		return s.loginTTL
	}
	return sessionTTL
}

// mfaPendingTTL bounds how long a password-verified, WebAuthn-pending login
// has to complete the ceremony — generous enough for a user to be prompted by
// their browser and touch a physical key, short enough that an abandoned
// attempt does not linger as a live, if narrow, credential.
const mfaPendingTTL = 5 * time.Minute

type loginIn struct {
	Username string `json:"username"`
	Password string `json:"password"`
	OTP      string `json:"otp"`
	// RADIUSState (Phase 269) echoes the state a previous reply carried in
	// `radius_state`: the RADIUS server asked for a further value and OTP is
	// the user's answer to it.
	RADIUSState string `json:"radius_state"`
	// MFARemember is the token a previous sign-in that proved a second
	// factor handed this browser (PAMv2's Phase 12, PAM_MFA_REMEMBER_MIN):
	// within the window it stands in for the TOTP or WebAuthn step.
	MFARemember string `json:"mfa_remember"`
}

// login verifies a username + password against the configured identity source
// (e.g. Active Directory) and issues a short-lived session token. The token is
// used as X-API-Key (portal) or the SSH proxy password, exactly like a per-user
// token — its role comes from the user's directory groups.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	// Snapshot the runtime config once: a concurrent hot-swap (e.g. clearing the
	// LDAP override) could otherwise null authn between the nil-check and the call.
	rt := s.rt()
	if rt.authn == nil {
		writeError(w, http.StatusServiceUnavailable, "password login is not configured")
		return
	}
	var in loginIn
	if !readJSON(w, r, &in) {
		return
	}
	var principal *auth.Principal
	var err error
	if in.RADIUSState != "" && rt.radius != nil && !rt.radiusSecondFactor {
		// Second leg of a RADIUS challenge (Phase 269): the state the server
		// handed back plus the code the user typed. The password is not
		// re-sent — the server already accepted it before challenging.
		state, derr := base64.StdEncoding.DecodeString(in.RADIUSState)
		if derr != nil {
			writeError(w, http.StatusBadRequest, "radius_state is not valid base64")
			return
		}
		principal, err = rt.radius.Continue(r.Context(), in.Username, in.OTP, state)
	} else {
		principal, err = rt.authn.Authenticate(r.Context(), in.Username, in.Password)
	}
	var challenge *auth.ChallengeError
	if errors.As(err, &challenge) {
		// Not a refusal: the RADIUS server wants a one-time code before it
		// decides. Nothing is minted; the client re-posts with otp + the state.
		s.auditAs(r.Context(), auditField(in.Username, 64), "login.challenge", "source:radius remote:"+r.RemoteAddr)
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error": "one-time code required", "mfa_required": true,
			"radius_state": base64.StdEncoding.EncodeToString(challenge.State),
			"message":      auditField(challenge.Message, 128),
		})
		return
	}
	if err != nil {
		s.log.Warn("login failed", "user", in.Username, "remote", r.RemoteAddr)
		// The username is UNAUTHENTICATED client input here — a failed login,
		// so nothing has vouched for it. It becomes the audit `actor`, which the
		// SIEM forwarder renders unquoted, so an unbounded value like
		// `alice detail=routine` would inject a competing field into every
		// forwarded record (2026-08-26 audit, M-2). Bound and quote it, exactly
		// as the SSH proxy already does with c.User() on the identical input.
		s.auditAs(r.Context(), auditField(in.Username, 64), "login.failed", "reason:credentials remote:"+r.RemoteAddr)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if s.signInNameRefused(r.Context(), principal.Name, "password", r.RemoteAddr) {
		writeError(w, http.StatusForbidden, "this account's name cannot be used with PAMv2; ask an administrator")
		return
	}

	enr, mfaErr := s.store.GetMFAEnrollment(r.Context(), principal.Name)
	if mfaErr != nil && !errors.Is(mfaErr, store.ErrNotFound) {
		// A store error must not silently downgrade a confirmed-MFA user to
		// password-only login — fail closed.
		storeError(w, mfaErr)
		return
	}
	// A user with confirmed TOTP is checked above WebAuthn deliberately: TOTP
	// fits in this one request (password+otp together), so leaving its branch
	// untouched keeps every existing TOTP user's login byte-for-byte the same.
	// WebAuthn only gets a look-in for a user with NO confirmed TOTP.
	var webauthnCreds []store.WebAuthnCredential
	if s.webAuthn != nil {
		var werr error
		webauthnCreds, werr = s.store.ListWebAuthnCredentials(r.Context(), principal.Name)
		if werr != nil {
			storeError(w, werr)
			return
		}
	}
	// A rescue code an administrator issued (PAMv2's Phase 12) stands in for
	// a lost local second factor, once; RADIUS as the second factor is its
	// own server's to recover.
	if in.OTP != "" && !(rt.radius != nil && rt.radiusSecondFactor) && s.rescueSignIn(w, r, principal, in.OTP) {
		return
	}
	// Within the deployment's window, a browser that proved this person's
	// factor is not asked for it again (PAMv2's Phase 12).
	hasFactor := (mfaErr == nil && enr.Confirmed) || len(webauthnCreds) > 0
	remembered := hasFactor && s.mfaRemembered(r.Context(), principal, in.MFARemember)
	proved := false
	switch {
	case rt.radius != nil && rt.radiusSecondFactor:
		// RADIUS as the second factor (Phase 269): the directory (or the
		// chain) vouched for the password; the RADIUS server vouches for the
		// code. Takes precedence over a local TOTP/WebAuthn enrolment for
		// password logins — one deployment, one second-factor authority — and
		// fails closed on any server error.
		if in.OTP == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "one-time code required", "mfa_required": true,
			})
			return
		}
		ok, ferr := rt.radius.SecondFactor(r.Context(), principal.Name, in.OTP)
		if ferr != nil {
			s.log.Error("radius second factor unavailable", "user", principal.Name, "err", ferr)
			s.auditAs(r.Context(), principal.Name, "login.failed", "reason:radius-unavailable remote:"+r.RemoteAddr)
			writeError(w, http.StatusServiceUnavailable, "second-factor server unavailable")
			return
		}
		if !ok {
			s.log.Warn("radius second factor refused", "user", principal.Name, "remote", r.RemoteAddr)
			s.auditAs(r.Context(), principal.Name, "login.failed", "reason:mfa source:radius remote:"+r.RemoteAddr)
			writeError(w, http.StatusUnauthorized, "invalid one-time code")
			return
		}
	case remembered:
		// Proved from this browser within the window: no factor asked.
	case mfaErr == nil && enr.Confirmed:
		// User has MFA — require a valid code (or a single-use recovery code).
		if in.OTP == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "multi-factor code required", "mfa_required": true,
			})
			return
		}
		if !s.checkSecondFactor(r.Context(), principal.Name, enr, in.OTP) {
			s.log.Warn("mfa failed", "user", principal.Name, "remote", r.RemoteAddr)
			s.auditAs(r.Context(), principal.Name, "login.failed", "reason:mfa remote:"+r.RemoteAddr)
			writeError(w, http.StatusUnauthorized, "invalid multi-factor code")
			return
		}
		proved = true
	case len(webauthnCreds) > 0:
		// Password verified; this user's second factor is WebAuthn, which
		// cannot fit in one request — BeginLogin needs to build a challenge
		// scoped to their credentials first. Mint a narrow MFAPending session
		// (usable for nothing but POST /api/webauthn/login/begin|finish) rather
		// than trusting a client-supplied username on a later, separate call —
		// that would let an unauthenticated caller enumerate who has WebAuthn
		// enrolled just by asking.
		token, _, err := s.issueSessionTTL(r.Context(), principal, auth.SessionScopeMFAPending, mfaPendingTTL)
		if err != nil {
			storeError(w, err)
			return
		}
		setActor(r.Context(), principal.Name)
		s.audit(withPrincipal(r.Context(), principal), "login", "user:"+principal.Name+" scope:mfa_pending")
		writeJSON(w, http.StatusOK, map[string]any{
			"webauthn_required": true,
			"token":             token,
			"username":          principal.Name,
		})
		return
	case rt.mfaRequired:
		// Policy requires MFA but the user has none yet: issue an
		// enrollment-only session so they can set it up, nothing else.
		token, _, err := s.issueSession(r.Context(), principal, auth.SessionScopeEnroll)
		if err != nil {
			storeError(w, err)
			return
		}
		setActor(r.Context(), principal.Name)
		s.audit(withPrincipal(r.Context(), principal), "login", "user:"+principal.Name+" scope:enroll")
		writeJSON(w, http.StatusOK, map[string]any{
			"mfa_enrollment_required": true,
			"token":                   token,
			"username":                principal.Name,
			"role":                    principal.Role,
		})
		return
	}

	token, sess, err := s.issueSession(r.Context(), principal, "")
	if err != nil {
		storeError(w, err)
		return
	}
	setActor(r.Context(), principal.Name)
	detail := fmt.Sprintf("user:%s role:%s", principal.Name, principal.Role)
	if remembered {
		detail += " mfa:remembered"
	}
	s.audit(withPrincipal(r.Context(), principal), "login", detail)
	out := map[string]any{
		"token":      token,
		"username":   principal.Name,
		"role":       principal.Role,
		"expires_at": sess.ExpiresAt,
	}
	if proved {
		s.rememberMFA(r.Context(), principal, out)
	}
	writeJSON(w, http.StatusCreated, out)
}

// mfaRemembered reports whether token is a remembered browser of principal's,
// within the deployment's window (PAMv2's Phase 12); false when the window is
// off, the token is empty or unknown, or the store cannot say.
func (s *Server) mfaRemembered(ctx context.Context, principal *auth.Principal, token string) bool {
	if s.mfaRememberWindow <= 0 || token == "" {
		return false
	}
	ok, err := s.store.MFARemembered(ctx, auth.CanonicalName(principal.Name), hashHex(token), time.Now())
	return err == nil && ok
}

// rememberMFA hands the browser that just proved principal's factor a token
// that skips it within the window, when the window is on and the person has a
// local row; out gains it and when it expires.
func (s *Server) rememberMFA(ctx context.Context, principal *auth.Principal, out map[string]any) {
	if s.mfaRememberWindow <= 0 {
		return
	}
	token, err := generateToken()
	if err != nil {
		return
	}
	until := time.Now().UTC().Add(s.mfaRememberWindow)
	if s.store.RememberMFA(ctx, auth.CanonicalName(principal.Name), hashHex(token), until) != nil {
		return
	}
	out["mfa_remember"], out["mfa_remember_expires_at"] = token, until
}

// signInNameRefused reports whether the name a sign-in source handed over is
// one no person may have (validPersonName), and if so records the refusal. It
// is asked by every route that turns an outside name into a session: the
// password sign-in (a directory, Entra, RADIUS), the OIDC callback and the SAML
// consumer.
//
// Phase 77 put the naming rule on every route that creates a name, because a
// colon or a control character in one becomes forged fields in the audit rows
// that mention it. A sign-in creates nothing and was held to nothing: the name
// came from the directory's attribute or the provider's claim as it was, became
// the actor of everything the person did, and was written into other people's
// rows as `requester:`, `approver:`, `invitee:`. Whoever controls that
// attribute at the provider controlled those rows; and a person the provider
// calls `break-glass` or `system` acted under PAMv1's own names. Refused here,
// before anything is minted.
//
// It is not in issueSessionBound, where every session passes, because that
// also mints for the two built-in principals themselves: an unsealed
// emergency session, and a ticket or a terminal token the bootstrap key asks
// for.
func (s *Server) signInNameRefused(ctx context.Context, name, source, remote string) bool {
	err := validPersonName(name)
	if err == nil {
		return false
	}
	s.log.Warn("sign-in refused: the name cannot be used", "user", auditField(name, 64), "source", source, "why", err.Error(), "remote", remote)
	// The name is the thing being refused, so it is bounded and quoted on its
	// way into the row, as a failed login's is.
	s.auditAs(ctx, auditField(name, 64), "login.failed", "reason:invalid-name source:"+source+" remote:"+remote)
	return true
}

// ssoNameRefused pins the name a single-sign-on user arrives under to the
// subject the provider says they are, and reports whether this sign-in must be
// refused: the name is held by another subject, or the pin could not be read
// or written. A refusal is audited here; so is a name's first holder.
//
// The name is the person everywhere else in PAMv1 (grants, four-eyes, the
// actor of the trail), and OIDC's `preferred_username` is a claim the provider
// does not promise is unique and some let people edit. So without this, a
// second person who gave themselves a first person's name at the provider
// signed in as them (2026-12 review, finding DF). The first (issuer, subject)
// to sign in under a name holds it; an administrator releases it
// (DELETE /api/sso-subjects/{id}) when an account was made again at the
// provider, which is a new subject and only a person can say is the same human.
func (s *Server) ssoNameRefused(ctx context.Context, source, issuer, subject, name, remote string) bool {
	who := fmt.Sprintf("source:%s issuer:%s sub:%s", source, auditField(issuer, 255), auditField(subject, 128))
	if subject == "" {
		// Nothing to pin to, and nothing that says who this is.
		s.log.Warn("sign-in refused: the provider named no subject", "user", name, "source", source, "remote", remote)
		s.auditAs(ctx, name, "login.failed", "reason:no-subject "+who+" remote:"+remote)
		return true
	}
	b := store.SSOSubject{Username: name, Source: source, Issuer: issuer, Subject: subject}
	created, err := s.store.BindSSOSubject(ctx, &b, time.Now())
	switch {
	case errors.Is(err, store.ErrConflict):
		s.log.Warn("sign-in refused: the name is held by another subject", "user", name, "source", source, "remote", remote)
		s.auditAs(ctx, name, "login.failed", "reason:name-held-by-another-subject "+who+" remote:"+remote)
		return true
	case err != nil:
		// It cannot be told whose name this is: nobody is waved through.
		s.log.Error("sign-in refused: the subject pin is unavailable", "user", name, "source", source, "err", err)
		s.auditAs(ctx, name, "login.failed", "reason:subject-pin-unavailable "+who+" remote:"+remote)
		return true
	case created:
		s.auditAs(ctx, name, "sso.subject_bound", who+" remote:"+remote)
	}
	return false
}

// errIdentityLocked is returned by issueSessionTTL for a locked local user
// (Phase 242); storeError maps it to 403.
var errIdentityLocked = errors.New("identity is locked")

// issueSession mints a session token (scope "" = full, "enroll" = MFA setup only).
// identityStopped says why the person named gets no session ("locked",
// "deactivated"), or "" when nothing stops them. A directory's person with no
// row is not lockable and passes.
func (s *Server) identityStopped(ctx context.Context, name string) (string, error) {
	rows, err := s.store.ListUsersNamed(ctx, name)
	if err != nil {
		return "", err
	}
	for i := range rows {
		switch {
		case rows[i].LockedAt(time.Now()):
			return "locked", nil
		case !rows[i].Active:
			return "deactivated", nil
		}
	}
	return "", nil
}

// recordSignInGroups stores the groups p's sign-in asserted on p's row, when
// there is one (a directory identity with no row keeps no token or key).
func (s *Server) recordSignInGroups(ctx context.Context, p *auth.Principal) error {
	rows, err := s.store.ListUsersNamed(ctx, p.Name)
	if err != nil {
		return err
	}
	groups := auth.CanonicalGroups(p.Groups)
	for i := range rows {
		if auth.CanonicalName(rows[i].Username) != auth.CanonicalName(p.Name) || slices.Equal(auth.CanonicalGroups(rows[i].SignInGroups), groups) {
			continue
		}
		if err := s.store.SetUserSignInGroups(ctx, rows[i].ID, groups); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) issueSession(ctx context.Context, p *auth.Principal, scope string) (string, store.Session, error) {
	return s.issueSessionTTL(ctx, p, scope, s.loginLifetime())
}

// issueSessionTTL mints a session token with an explicit lifetime (break-glass
// sessions use a short TTL).
func (s *Server) issueSessionTTL(ctx context.Context, p *auth.Principal, scope string, ttl time.Duration) (string, store.Session, error) {
	return s.issueSessionBound(ctx, p, scope, ttl, nil)
}

// issueSessionBound is issueSessionTTL for a session bound to one target — a
// session-MFA ticket (Phase 244) — with targetID nil for every other kind.
// A token made by a principal signed in by certificate (PAMv2's Phase 19) is
// bound to that certificate too: an extension, terminal, viewer or watch
// token, or a session-MFA ticket, is held to it at every request as the
// sign-in is, and ends with its revocation. A fresh sign-in carries none.
func (s *Server) issueSessionBound(ctx context.Context, p *auth.Principal, scope string, ttl time.Duration, targetID *int64) (string, store.Session, error) {
	return s.issueSessionWith(ctx, p, scope, ttl, targetID, p.CertSHA256)
}

// issueSessionWith is issueSessionBound with the fingerprint of the client
// certificate a sign-in by certificate was made with (PAMv2's Phase 19), ""
// for every other sign-in.
func (s *Server) issueSessionWith(ctx context.Context, p *auth.Principal, scope string, ttl time.Duration, targetID *int64, certSHA256 string) (string, store.Session, error) {
	// A locked identity (Phase 242) gets no session at all, whichever door it
	// came through — an SSO login for a locked local row is refused here,
	// audited as a failed login, rather than minting a token the resolver
	// would refuse on its first use. A directory identity with no local row
	// is not lockable and passes.
	// Looked up ignoring case, as the resolver does: a directory sign-in is
	// named in lower case and a row keeps the capitals it was created with. A
	// deactivated row refuses here too, for the same reason a locked one does:
	// the resolver would refuse the token on its first use.
	reason, uerr := s.identityStopped(ctx, p.Name)
	if uerr != nil {
		return "", store.Session{}, uerr
	}
	if reason != "" {
		s.auditAs(ctx, p.Name, "login.failed", "reason:"+reason)
		return "", store.Session{}, errIdentityLocked
	}
	// A full sign-in records on the person's row the groups it asserted
	// (fixed in v0.3.1), so that what proves who they are without signing in
	// again, a personal token or a registered SSH key, carries them too: a
	// rule that denies a directory group holds there as it does here. Every
	// full sign-in replaces them, so a membership the directory removed goes
	// at the next one. Recorded before the session exists, or no session.
	if scope == "" {
		if err := s.recordSignInGroups(ctx, p); err != nil {
			return "", store.Session{}, err
		}
	}
	token, err := generateToken()
	if err != nil {
		return "", store.Session{}, err
	}
	// Persist the full matched role set only when it's a genuine multi-group union
	// (more than the primary role), so single-role sessions stay unchanged.
	roles := ""
	if len(p.Roles) > 1 {
		roles = auth.JoinRoles(p.Roles)
	}
	sess := store.Session{
		Username:  p.Name,
		Role:      string(p.Role),
		Roles:     roles,
		Scope:     scope,
		TokenHash: hashHex(token),
		ExpiresAt: time.Now().Add(ttl).UTC(),
		TargetID:  targetID,
		// The groups the sign-in asserted (PAMv2's Phase 16), read at every
		// use of this session for grants that name a group.
		Groups:     auth.CanonicalGroups(p.Groups),
		CertSHA256: certSHA256,
	}
	// Where this login came from (Phase 294), so its owner can tell it from
	// their other ones in a list. Informational only.
	sess.Remote, sess.UserAgent = loginOrigin(ctx)
	if err := s.store.CreateSession(ctx, &sess); err != nil {
		return "", store.Session{}, err
	}
	return token, sess, nil
}

// me returns the calling identity — name, role, break-glass flag, and the stable
// names of the capabilities its role holds — so the portal can show only the menu
// options the identity may use (panels still tolerate a 403 as defense in depth).
//
// scoped_approver (Phase 246) reports a principal without the approve
// capability that may still decide requests for some safe's targets, so the
// console can offer the approvals screen to exactly the people who can use it.
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	scoped := false
	if !p.Can(auth.CapApprove) {
		if targets, err := s.scopedApprovalTargets(r.Context(), p); err == nil {
			scoped = len(targets) > 0
		}
	}
	out := map[string]any{
		"name":            p.Name,
		"role":            string(p.Role),
		"break_glass":     p.BreakGlass,
		"capabilities":    p.CapabilityNames(),
		"scoped_approver": scoped,
		// The console asks for a justification before opening a session when
		// the deployment requires one everywhere (Phase 301); a target's own
		// flag is on the target row it already holds.
		"connect_reason_required": s.requireConnectReason,
	}
	// The agent broker's console, for a person signed in in full (PAMv2's
	// Phase 4): the portal opens it with their key, so one sign-in serves
	// both. Never for a bootstrap or break-glass key, which are this
	// program's own and must not travel, nor a key minted for one ceremony,
	// which the agent broker refuses anyway.
	if s.agentBrokerURL != "" && !p.Bootstrap && !p.BreakGlass && p.NarrowScope() == auth.ScopeNone {
		out["agent_broker_url"] = s.agentBrokerURL
	}
	writeJSON(w, http.StatusOK, out)
}

// checkSecondFactor accepts a valid TOTP code or a single-use recovery code.
// The decision is auth.VerifySecondFactor, shared with the per-session MFA
// ticket mint and the SSH proxy's in-band prompt (Phase 244), so a code means
// the same thing — replay guard included — wherever it is typed.
func (s *Server) checkSecondFactor(ctx context.Context, username string, enr *store.MFAEnrollment, otp string) bool {
	factor, err := auth.VerifySecondFactor(ctx, s.store, s.vault, enr, username, otp, time.Now())
	if err != nil {
		// The replay guard is a security control: a store error that prevents
		// recording the step has already failed closed (factor is "").
		s.log.Warn("totp replay check failed; rejecting code", "user", username, "err", err)
	}
	if factor == auth.FactorRecovery {
		s.audit(ctx, "mfa.recovery_used", "user:"+username)
	}
	return factor != ""
}

// hashHex returns the hex-encoded SHA-256 of s. Used to derive the lookup hashes
// stored for session/user tokens and recovery codes (plaintext is never stored).
// It delegates to auth.TokenHash so every token-hashing site shares one
// definition — see the rationale there.
func hashHex(s string) string { return auth.TokenHash(s) }

// logout revokes the caller's own session token.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	// ErrNotFound is fine — bootstrap/token identities have no session row — but a
	// real store error must not be reported as a successful revocation.
	err := s.store.DeleteSession(r.Context(), hashHex(r.Header.Get("X-API-Key")))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "logout", actorFrom(r.Context()))
	w.WriteHeader(http.StatusNoContent)
}

// --- multi-factor authentication (TOTP) ---

// mfaEnroll generates a new TOTP secret for the caller and returns it once
// (plus an otpauth:// URI for the authenticator app). The enrollment is
// unconfirmed until the user proves a code via mfaVerify.
