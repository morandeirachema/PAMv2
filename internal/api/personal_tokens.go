package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// Tokens a person makes for themselves (PAMv2's Phase 11). A person with a
// local users row creates, lists and revokes their own API tokens, each with
// an expiry no later than PAM_PERSONAL_TOKEN_MAX_DAYS allows; a token acts as
// its owner with exactly their rights (auth.Resolver.personalToken), never
// more. An administrator (manage_users) sees everyone's and revokes any. Each
// step is a row of the trail, written before the answer.

// defaultPersonalTokenMaxDays is PAM_PERSONAL_TOKEN_MAX_DAYS' default.
const defaultPersonalTokenMaxDays = 90

// personalTokenMaxDays is the ceiling on a personal token's life.
func (s *Server) personalTokenMaxDays() int {
	if s.personalTokenDays > 0 {
		return s.personalTokenDays
	}
	return defaultPersonalTokenMaxDays
}

// tokenOwner is the person behind p who may hold personal tokens: a whole
// identity of a person with a local users row, not presenting a personal
// token itself. It writes the refusal and reports false otherwise.
func (s *Server) tokenOwner(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	p := principalFrom(r.Context())
	switch {
	case p.Bootstrap || p.BreakGlass || p.IsAgent():
		writeError(w, http.StatusForbidden, "personal tokens are a person's, and this key is not one person's")
		return nil, false
	case p.PersonalToken != 0:
		writeError(w, http.StatusForbidden, "a personal token cannot manage personal tokens; sign in")
		return nil, false
	case p.NarrowScope() != auth.ScopeNone:
		// A session that has not finished signing in (an enrolment-only one,
		// after a password where a second factor is required, or after a
		// rescue) or that was minted for one purpose makes no credential of
		// its own: it would be a whole identity without the second factor
		// (found by the audit of 2026-12-10).
		writeError(w, http.StatusForbidden, "finish signing in first: this session cannot make a credential")
		return nil, false
	}
	u, err := s.store.GetUserByUsername(r.Context(), auth.CanonicalName(p.Name))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusConflict, "personal tokens need a local user row: ask an administrator to create one for you")
		return nil, false
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return nil, false
	}
	return u, true
}

// createPersonalToken is POST /api/me/tokens {name, expires_in_days}: 201
// with the token, shown once.
func (s *Server) createPersonalToken(w http.ResponseWriter, r *http.Request) {
	u, ok := s.tokenOwner(w, r)
	if !ok {
		return
	}
	var in struct {
		Name          string `json:"name"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if !readJSON(w, r, &in) || !checkName(w, "name", in.Name) {
		return
	}
	// A sign-in by certificate (PAMv2's Phase 19) is held to that certificate
	// at every request; a personal token is not, and would outlive its
	// revocation by months.
	if principalFrom(r.Context()).CertSHA256 != "" {
		writeError(w, http.StatusConflict, "a sign-in by certificate makes no personal token: it would outlive the certificate's revocation; sign in with your password or SSO to make one")
		return
	}
	ceiling := s.personalTokenMaxDays()
	if in.ExpiresInDays < 1 || in.ExpiresInDays > ceiling {
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("expires_in_days must be 1 to %d (PAM_PERSONAL_TOKEN_MAX_DAYS)", ceiling))
		return
	}
	token, err := auth.NewPersonToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rng error")
		return
	}
	t := store.PersonalToken{Username: u.Username, Name: in.Name, TokenHash: hashHex(token),
		ExpiresAt: time.Now().UTC().Add(time.Duration(in.ExpiresInDays) * 24 * time.Hour)}
	// A token made with a token that expires ends with it (PAMv2's Phase 14,
	// finding EE): a person given a day does not keep three months.
	capped := ""
	if at := principalFrom(r.Context()).KeyExpiresAt; at != nil && t.ExpiresAt.After(*at) {
		t.ExpiresAt, capped = at.UTC(), " capped_by:token"
	}
	if err := s.store.CreatePersonalToken(r.Context(), &t); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "you already have a token of that name")
			return
		}
		storeError(w, err)
		return
	}
	// Recorded before the token is handed over; without the record it is
	// taken back.
	if err := s.auditAs(r.Context(), actorFrom(r.Context()), "token.create", fmt.Sprintf("token:%d user:%s name:%s expires:%s%s",
		t.ID, auditField(u.Username, 128), auditField(t.Name, 128), t.ExpiresAt.Format(time.RFC3339), capped)); err != nil {
		_ = s.store.DeletePersonalToken(r.Context(), t.ID)
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; no token was made")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": token, "personal_token": t})
}

// listPersonalTokens is GET /api/me/tokens: the caller's own, never a token.
func (s *Server) listPersonalTokens(w http.ResponseWriter, r *http.Request) {
	u, ok := s.tokenOwner(w, r)
	if !ok {
		return
	}
	ts, err := s.store.ListPersonalTokens(r.Context(), u.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, ts)
}

// revokeOwnPersonalToken is DELETE /api/me/tokens/{id}: one of the caller's
// own; anyone else's is 404, as one that does not exist.
func (s *Server) revokeOwnPersonalToken(w http.ResponseWriter, r *http.Request) {
	u, ok := s.tokenOwner(w, r)
	if !ok {
		return
	}
	s.revokePersonalToken(w, r, u.Username)
}

// listAllPersonalTokens is GET /api/tokens (manage_users): everyone's.
func (s *Server) listAllPersonalTokens(w http.ResponseWriter, r *http.Request) {
	ts, err := s.store.ListPersonalTokens(r.Context(), "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, ts)
}

// revokeAnyPersonalToken is DELETE /api/tokens/{id} (manage_users).
func (s *Server) revokeAnyPersonalToken(w http.ResponseWriter, r *http.Request) {
	s.revokePersonalToken(w, r, "")
}

// revokePersonalToken deletes the token of that id, held by owner unless
// owner is "", and records it.
func (s *Server) revokePersonalToken(w http.ResponseWriter, r *http.Request, owner string) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	ts, err := s.store.ListPersonalTokens(r.Context(), owner)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	var t *store.PersonalToken
	for i := range ts {
		if ts[i].ID == id {
			t = &ts[i]
		}
	}
	if t == nil {
		writeError(w, http.StatusNotFound, "no such token")
		return
	}
	if err := s.store.DeletePersonalToken(r.Context(), id); err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "token.revoke", fmt.Sprintf("token:%d user:%s name:%s", t.ID, auditField(t.Username, 128), auditField(t.Name, 128)))
	w.WriteHeader(http.StatusNoContent)
}
