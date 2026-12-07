package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 50: the person behind a session, by who they are.
//
// Phase 47 names the human behind a session by the `sub` of the token a
// `delegation: user` issuer minted, and four-eyes compares that string with a
// PAMvMCP username. An identity provider whose subjects are opaque ids, which
// is most of them, never produces a `sub` that equals a username: the person
// is in the record and in policy, and nothing stops them from approving the
// call they asked for. An administrator binds a PAMvMCP human to the subjects
// that human signs in with; the decision then resolves (issuer, subject) to
// that human and refuses them (broker.SessionAccount, broker.Excluded).
//
// A binding changes only who may approve. Policy and the record keep the
// verified `sub`: `caller.user` and `user:` mean what they meant before a
// binding existed.

// maxIssuerLen bounds the issuer of a binding; a configured issuer is far
// shorter, and the value must be one of them anyway.
const maxIssuerLen = 2048

func (s *Server) userSubjectRoutes() {
	s.mux.Handle("POST /api/users/{id}/subjects", s.authz(auth.CapManageUsers, s.bindUserSubject))
	s.mux.Handle("DELETE /api/users/{id}/subjects/{sid}", s.authz(auth.CapManageUsers, s.unbindUserSubject))
}

// userView is a human as a listing shows them: the row and the subjects they
// are bound to.
type userView struct {
	store.User
	Subjects []subjectView `json:"subjects,omitempty"`
}

// subjectView is a binding as a listing shows it: the row and how it was
// made, `stated` by an administrator or `proven` by the human (Phase 52).
type subjectView struct {
	store.UserSubject
	Made string `json:"made"`
}

func viewOfSubject(b store.UserSubject) subjectView {
	return subjectView{UserSubject: b, Made: b.Made()}
}

// usersWithSubjects is the user listing: every human with their bindings.
func (s *Server) usersWithSubjects(r *http.Request) ([]userView, error) {
	us, err := s.store.ListUsers(r.Context())
	if err != nil {
		return nil, err
	}
	subjects, err := s.store.ListUserSubjects(r.Context())
	if err != nil {
		return nil, err
	}
	by := map[int64][]subjectView{}
	for _, b := range subjects {
		by[b.UserID] = append(by[b.UserID], viewOfSubject(b))
	}
	out := make([]userView, 0, len(us))
	for _, u := range us {
		out = append(out, userView{User: u, Subjects: by[u.ID]})
	}
	return out, nil
}

// userByID finds a human by id (the store reads them by name or by token).
func (s *Server) userByID(ctx context.Context, id int64) (*store.User, error) {
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	for i := range users {
		if users[i].ID == id {
			return &users[i], nil
		}
	}
	return nil, store.ErrNotFound
}

// bindUserSubject binds a human to one subject of one issuer. The issuer must
// be one this server takes users' tokens from: a binding under any other
// would name a subject no session can ever carry. The subject is held to what
// a token's `sub` is held to, and taken as given: no trimming and no case
// folding, because the token's claim gets none. The binding is recorded or it
// does not stand.
// onlyAdmin refuses, with 403 and on record, anyone but an administrator. A
// binding of a person to a provider subject is an administrator's (PAMv2's
// Phase 4): four-eyes reads it to know who is behind a session, and since
// people are the server's, a custom profile may hold manage_users without
// being one, and could otherwise move their own subject onto someone else.
func (s *Server) onlyAdmin(w http.ResponseWriter, r *http.Request, what string) bool {
	p := principalFrom(r.Context())
	if p.IsAdmin() {
		return true
	}
	s.audit(r.Context(), p.Name, "auth.denied", "reason:admin-only what:"+strings.ReplaceAll(what, " ", "-"))
	writeError(w, http.StatusForbidden, "only an administrator may "+what)
	return false
}

func (s *Server) bindUserSubject(w http.ResponseWriter, r *http.Request) {
	if !s.onlyAdmin(w, r, "bind a person to a provider subject") {
		return
	}
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var in struct {
		Issuer  string `json:"issuer"`
		Subject string `json:"subject"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch {
	case in.Issuer == "" || in.Subject == "":
		writeError(w, http.StatusBadRequest, "issuer and subject are required")
		return
	case len(in.Issuer) > maxIssuerLen:
		writeError(w, http.StatusBadRequest, "issuer is too long")
		return
	case !jwtid.ValidUser(in.Subject):
		writeError(w, http.StatusBadRequest, fmt.Sprintf("subject must be at most %d bytes of UTF-8 with no control character", jwtid.MaxUserLen))
		return
	case in.Subject != strings.TrimSpace(in.Subject):
		// A token's `sub` is matched byte for byte; a pasted space would make
		// a binding that silently never matches.
		writeError(w, http.StatusBadRequest, "subject starts or ends with white space; a token's sub is matched exactly")
		return
	}
	if s.opts.Issuers == nil || !s.opts.Issuers().UserDelegation(in.Issuer) {
		writeError(w, http.StatusConflict, "issuer is not one declared `delegation: user`: no session carries a user from it")
		return
	}
	u, err := s.userByID(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "user not found"))
		return
	}
	p := principalFrom(r.Context())
	b := &store.UserSubject{UserID: u.ID, Issuer: in.Issuer, Subject: in.Subject, CreatedBy: p.Name}
	switch err := s.store.BindUserSubject(r.Context(), b); {
	case errors.Is(err, store.ErrConflict):
		msg := "that subject of that issuer is already bound"
		if holder, herr := s.store.UserBySubject(r.Context(), in.Issuer, in.Subject); herr == nil {
			msg += " to user " + holder.Username
		}
		writeError(w, http.StatusConflict, msg+"; one subject names one human")
		return
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "user not found")
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "store error; nothing was bound")
		return
	}
	if err := s.mustAudit(r.Context(), p.Name, store.ActionUserSubjectBound, subjectDetail(u, b)); err != nil {
		if rerr := s.store.UnbindUserSubject(r.Context(), u.ID, b.ID); rerr != nil {
			// Not "nothing was bound" when something was (gap G62).
			s.log.Error("user subjects: trail down and the binding could not be taken back", "user", u.Username, "binding", b.ID, "err", rerr)
			writeError(w, http.StatusServiceUnavailable, fmt.Sprintf("audit unavailable, and the binding could not be taken back: binding %d of user %s may stand with no record of it; check GET /api/users", b.ID, u.Username))
			return
		}
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; nothing was bound")
		return
	}
	writeJSON(w, http.StatusCreated, b)
}

// unbindUserSubject removes one binding of one human. It widens who may
// approve (that human is again a stranger to the sessions the subject opens),
// so it too is recorded or put back.
func (s *Server) unbindUserSubject(w http.ResponseWriter, r *http.Request) {
	if !s.onlyAdmin(w, r, "unbind a person from a provider subject") {
		return
	}
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sid, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil || sid <= 0 {
		writeError(w, http.StatusBadRequest, "invalid subject id")
		return
	}
	u, err := s.userByID(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "user not found"))
		return
	}
	subjects, err := s.store.ListUserSubjects(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	var b *store.UserSubject
	for i := range subjects {
		if subjects[i].ID == sid && subjects[i].UserID == u.ID {
			b = &subjects[i]
		}
	}
	if b == nil {
		writeError(w, http.StatusNotFound, "no such subject bound to this user")
		return
	}
	if err := s.store.UnbindUserSubject(r.Context(), u.ID, b.ID); err != nil {
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "no such subject bound to this user"))
		return
	}
	p := principalFrom(r.Context())
	if err := s.mustAudit(r.Context(), p.Name, store.ActionUserSubjectUnbound, subjectDetail(u, b)+" bound_by:"+broker.Field(b.CreatedBy, 64)); err != nil {
		back := &store.UserSubject{UserID: u.ID, Issuer: b.Issuer, Subject: b.Subject, CreatedBy: b.CreatedBy}
		if rerr := s.store.BindUserSubject(r.Context(), back); rerr != nil {
			// The removal widens who may approve; the administrator is told
			// it may stand rather than that it was kept (gap G62).
			s.log.Error("user subjects: trail down and the binding could not be put back", "user", u.Username, "binding", b.ID, "err", rerr)
			writeError(w, http.StatusServiceUnavailable, fmt.Sprintf("audit unavailable, and the binding could not be put back: user %s may no longer be bound to that subject, with no record of it, and so may approve the calls made for it; check GET /api/users", u.Username))
			return
		}
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the binding was kept")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"unbound": b, "user": u.Username})
}

// subjectDetail is the trail's account of a binding. The subject is whatever
// an issuer puts in `sub`, so it goes through Field like every untrusted
// string; the issuer is a configured one.
func subjectDetail(u *store.User, b *store.UserSubject) string {
	return fmt.Sprintf("user:%s id:%d binding:%d issuer:%s subject:%s", u.Username, u.ID, b.ID, broker.Field(b.Issuer, 256), broker.Field(b.Subject, broker.MaxUserRunes))
}
