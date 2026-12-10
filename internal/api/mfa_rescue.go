package api

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// Administrator-assisted second-factor recovery (PAMv2's Phase 12). A person
// who lost their second factor asks an administrator, who checks who they
// are out of band and issues a single-use rescue code
// (POST /api/users/{id}/mfa/rescue). With PAM_MFA_RESCUE_FOUR_EYES a second
// administrator approves it (POST /api/mfa-rescues/{id}/approve), and only
// then is the code made, shown to them alone. The person types it at
// sign-in in place of the factor, within the hour: their old factors are
// removed and the session can only enroll a new one. Nobody rescues
// themselves; every step is on record and alerted.

// rescueTTL is how long a rescue code works after it is issued.
const rescueTTL = time.Hour

// newRescueCode returns a rescue code: 20 random bytes, base32, grouped.
func newRescueCode() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
	return "rescue-" + s[:8] + "-" + s[8:16] + "-" + s[16:24] + "-" + s[24:], nil
}

// rescueAlert records and announces a step of a rescue.
func (s *Server) rescueAlert(ctx context.Context, r *http.Request, action, detail string) error {
	err := s.auditAs(ctx, actorFrom(ctx), action, detail)
	s.alerter.Notify(ctx, alert.Event{Type: action, Actor: actorFrom(ctx), Detail: detail, Remote: r.RemoteAddr, Time: time.Now()})
	return err
}

// issueMFARescue is POST /api/users/{id}/mfa/rescue (manage_users).
func (s *Server) issueMFARescue(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	u, err := s.store.GetUser(r.Context(), id)
	if err != nil {
		storeError(w, err)
		return
	}
	s.issueRescueFor(w, r, u.Username)
}

// issueMFARescueByName is issueMFARescue for a person named rather than
// numbered: a directory's person signs in with a password and a second factor
// and has no users row, and they are who loses a phone (audit of 2026-12-10).
// The name must be someone's: a row, or a factor kept under it.
func (s *Server) issueMFARescueByName(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Username string `json:"username"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := validPersonName(in.Username); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := personName(in.Username)
	known := false
	if rows, err := s.store.ListUsersNamed(r.Context(), name); err != nil {
		storeError(w, err)
		return
	} else if len(rows) > 0 {
		known = true
	}
	if !known {
		if e, err := s.store.GetMFAEnrollment(r.Context(), name); err == nil && e != nil {
			known = true
		} else if creds, err := s.store.ListWebAuthnCredentials(r.Context(), name); err == nil && len(creds) > 0 {
			known = true
		}
	}
	if !known {
		writeError(w, http.StatusNotFound, "nobody of that name has a second factor here")
		return
	}
	s.issueRescueFor(w, r, name)
}

// issueRescueFor issues, or with four-eyes asks for, a rescue of username's
// second factor.
func (s *Server) issueRescueFor(w http.ResponseWriter, r *http.Request, username string) {
	u := struct{ Username string }{username}
	var err error
	p := principalFrom(r.Context())
	if auth.SamePerson(p.Name, u.Username) {
		writeError(w, http.StatusForbidden, "nobody issues a rescue for their own second factor: ask another administrator")
		return
	}
	rescue := store.MFARescue{Username: u.Username, RequestedBy: p.Name, ExpiresAt: time.Now().UTC().Add(rescueTTL)}
	var code string
	if !s.mfaRescueFourEyes {
		if code, err = newRescueCode(); err != nil {
			writeError(w, http.StatusInternalServerError, "rng error")
			return
		}
		rescue.CodeHash, rescue.ApprovedBy = hashHex(code), p.Name
	}
	if err := s.store.CreateMFARescue(r.Context(), &rescue); err != nil {
		storeError(w, err)
		return
	}
	detail := fmt.Sprintf("rescue:%d user:%s four_eyes:%t expires:%s", rescue.ID, auditField(u.Username, 128), s.mfaRescueFourEyes, rescue.ExpiresAt.Format(time.RFC3339))
	if err := s.rescueAlert(r.Context(), r, "mfa.rescue_issued", detail); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the rescue stands unused, and expires within the hour")
		return
	}
	out := map[string]any{"rescue": rescue}
	if code != "" {
		out["code"] = code
	} else {
		out["pending"] = "another administrator must approve it: POST /api/mfa-rescues/" + strconv.FormatInt(rescue.ID, 10) + "/approve"
	}
	writeJSON(w, http.StatusCreated, out)
}

// approveMFARescue is POST /api/mfa-rescues/{id}/approve (manage_users): a
// second administrator, neither the one who asked nor the person rescued,
// makes the code and is shown it.
func (s *Server) approveMFARescue(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	all, err := s.store.ListMFARescues(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	var rescue *store.MFARescue
	for i := range all {
		if all[i].ID == id {
			rescue = &all[i]
		}
	}
	if rescue == nil {
		writeError(w, http.StatusNotFound, "no such rescue")
		return
	}
	p := principalFrom(r.Context())
	if auth.SamePerson(p.Name, rescue.RequestedBy) || auth.SamePerson(p.Name, rescue.Username) {
		writeError(w, http.StatusForbidden, "a rescue is approved by an administrator who neither asked for it nor is rescued by it")
		return
	}
	code, err := newRescueCode()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rng error")
		return
	}
	if err := s.store.ApproveMFARescue(r.Context(), id, p.Name, hashHex(code), time.Now()); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "this rescue is approved, used or expired")
			return
		}
		storeError(w, err)
		return
	}
	detail := fmt.Sprintf("rescue:%d user:%s requested_by:%s", id, auditField(rescue.Username, 128), auditField(rescue.RequestedBy, 128))
	if err := s.rescueAlert(r.Context(), r, "mfa.rescue_approved", detail); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the code was not handed over, and the rescue expires within the hour")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": code, "expires_at": rescue.ExpiresAt})
}

// listMFARescues is GET /api/mfa-rescues (manage_users).
func (s *Server) listMFARescues(w http.ResponseWriter, r *http.Request) {
	all, err := s.store.ListMFARescues(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, all)
}

// rescueSignIn reports whether otp is a rescue code of principal's that this
// sign-in spends, and if so answers it: the person's old second factors are
// removed, recorded and alerted, and the session issued can only enroll a new
// one. A store error spends nothing and answers nothing: the caller goes on
// to check the factor as usual.
func (s *Server) rescueSignIn(w http.ResponseWriter, r *http.Request, principal *auth.Principal, otp string) bool {
	otp = strings.TrimSpace(otp)
	if !strings.HasPrefix(otp, "rescue-") {
		return false
	}
	name := auth.CanonicalName(principal.Name)
	// A locked or deactivated person gets no session, so their code is not
	// spent and their factors are not removed for nothing (audit of
	// 2026-12-10: the lock was read only after both).
	if reason, err := s.identityStopped(r.Context(), name); err != nil || reason != "" {
		return false
	}
	ok, err := s.store.ConsumeMFARescue(r.Context(), name, hashHex(otp), time.Now())
	if err != nil || !ok {
		return false
	}
	ctx := withPrincipal(r.Context(), principal)
	setActor(r.Context(), principal.Name)
	if err := s.store.DeleteMFAEnrollment(ctx, name); err != nil && !errors.Is(err, store.ErrNotFound) {
		storeError(w, err)
		return true
	}
	if creds, err := s.store.ListWebAuthnCredentials(ctx, name); err == nil {
		for _, c := range creds {
			_ = s.store.DeleteWebAuthnCredential(ctx, c.ID, name)
		}
	}
	// Whoever holds a browser remembered for the old factor skips nothing now.
	_, _ = s.store.ForgetMFA(ctx, name)
	_ = s.rescueAlert(ctx, r, "mfa.rescue_used", "user:"+auditField(name, 128)+" factors:removed scope:enroll")
	token, _, err := s.issueSession(ctx, principal, auth.SessionScopeEnroll)
	if err != nil {
		storeError(w, err)
		return true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mfa_enrollment_required": true,
		"rescued":                 true,
		"token":                   token,
		"username":                principal.Name,
		"role":                    principal.Role,
	})
	return true
}
