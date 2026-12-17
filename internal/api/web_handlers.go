package api

// web_handlers.go is the door to a web session (PAMv2's Phase 30): a token
// for ONE web target, sixty seconds, single use, in a link to the web session
// listener, which spends it, runs the admission every session takes, makes
// the console's login with the vaulted secret and proxies the session. This
// answers before any link is followed the refusals a browser could only see
// as a page: the listener is off, the target is not a web target, the
// credential is not one the caller may use, a justification is missing.

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
)

// webTokenTTL bounds a web token, as terminalTokenTTL does a terminal's.
const webTokenTTL = 60 * time.Second

// webToken implements POST /api/web-token {"target_id", "credential_id"?}.
func (s *Server) webToken(w http.ResponseWriter, r *http.Request) {
	if s.webPublicURL == "" {
		writeError(w, http.StatusNotFound, "web sessions are not on (PAM_WEB_ADDR and PAM_WEB_PUBLIC_URL)")
		return
	}
	p := principalFrom(r.Context())
	var in struct {
		TargetID     int64  `json:"target_id"`
		CredentialID *int64 `json:"credential_id"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	target, err := s.store.GetTarget(r.Context(), in.TargetID)
	if err != nil {
		storeError(w, err)
		return
	}
	if target.Protocol != "web" {
		writeError(w, http.StatusUnprocessableEntity, "a web session opens web targets only")
		return
	}
	cred, ok := s.terminalCredential(w, r, target, in.CredentialID)
	if !ok {
		return
	}
	if allowed, err := s.authorizedForCredential(r.Context(), target, &cred.ID, auth.ActionUse); err != nil {
		storeError(w, err)
		return
	} else if !allowed {
		s.audit(r.Context(), "web.session.denied", "target:"+target.Name+" cred_user:"+cred.Username+" reason:target-policy")
		writeError(w, http.StatusForbidden, "not authorized for this target")
		return
	}
	reason, ok := s.connectReasonGate(w, r, target, "web.session.denied", r.Header.Get(connectReasonHeader))
	if !ok {
		return
	}
	token, sess, err := s.issueSessionBound(r.Context(), p, auth.SessionScopeWeb, webTokenTTL, &target.ID)
	if err != nil {
		storeError(w, err)
		return
	}
	q := url.Values{"t": {token}, "u": {cred.Username}}
	if reason != "" {
		q.Set("r", reason)
	}
	s.audit(r.Context(), "web.token", fmt.Sprintf("target:%s cred_user:%s ttl:%s", target.Name, cred.Username, webTokenTTL))
	writeJSON(w, http.StatusOK, map[string]any{
		"url": s.webPublicURL + "/_pam/open?" + q.Encode(), "expires_at": sess.ExpiresAt, "target": target.Name, "cred_user": cred.Username,
	})
}
