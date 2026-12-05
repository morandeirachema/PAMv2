package api

import (
	"fmt"
	"net/http"

	"github.com/morandeirachema/pamv2/internal/store"
)

// listSSOSubjects answers which single-sign-on subject holds which name
// (GET /api/sso-subjects, CapManageUsers). See Server.ssoNameRefused for what
// a held name is and why.
func (s *Server) listSSOSubjects(w http.ResponseWriter, r *http.Request) {
	held, err := s.store.ListSSOSubjects(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	if held == nil {
		held = []store.SSOSubject{}
	}
	writeJSON(w, http.StatusOK, held)
}

// releaseSSOSubject frees one held name (DELETE /api/sso-subjects/{id},
// CapManageUsers): the next subject to sign in under it takes it. It is how a
// person whose account was made again at the provider gets their name back,
// and it is a decision about who somebody is, so it is recorded before it is
// made: a release the trail cannot hold does not happen.
func (s *Server) releaseSSOSubject(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	held, err := s.store.ListSSOSubjects(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	var b *store.SSOSubject
	for i := range held {
		if held[i].ID == id {
			b = &held[i]
			break
		}
	}
	if b == nil {
		storeError(w, store.ErrNotFound)
		return
	}
	if !s.mustAudit(w, r.Context(), "sso.subject_released", fmt.Sprintf("user:%s source:%s issuer:%s sub:%s",
		auditField(b.Username, 128), b.Source, auditField(b.Issuer, 255), auditField(b.Subject, 128))) {
		return
	}
	if err := s.store.DeleteSSOSubject(r.Context(), id); err != nil {
		storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
