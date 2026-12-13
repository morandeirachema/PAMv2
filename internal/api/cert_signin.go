package api

import (
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/clientcert"
	"github.com/morandeirachema/pamv2/internal/store"
)

// A person's client certificate signs them in (PAMv2's Phase 19). It is a
// sign-in source beside the password, the directory and single sign-on: the
// certificate names the person (clientcert), the person must have a row, and
// then the same second half every source has (identityStopped's lock and
// deactivation in issueSession, the IP allowlist and device binding in
// sourceGates at every request). The session it mints is bound to the
// certificate's SHA-256, lasts no longer than the certificate, and every
// request of it presents the certificate again, still good (CertificateStill
// from sourceGates): a revocation ends it at the next request.

// errNoCertificateSignIn is a deployment that names no client CA.
var errNoCertificateSignIn = errors.New("certificate sign-in is not configured")

// presentedCertificate is the request's certificate chain and where it came
// from: the TLS connection, or the trusted proxy's header.
func (s *Server) presentedCertificate(r *http.Request) ([]*x509.Certificate, string) {
	return clientcert.FromRequest(r, s.clientCertHeader, s.trustedProxyHops > 0)
}

// CertificateStill reports whether the request presents the certificate with
// fingerprint sha, still good (trusted, unexpired, unrevoked); nil when it
// does. It is the check every request of a sign-in by certificate passes,
// here and at the agent broker's console.
func (s *Server) CertificateStill(r *http.Request, sha string) error {
	if s.clientCert == nil {
		return clientcert.ErrUntrusted // nothing here can check it any more
	}
	chain, _ := s.presentedCertificate(r)
	id, err := s.clientCert.Verify(chain)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(id.SHA256), []byte(sha)) != 1 {
		return clientcert.ErrAbsent // another certificate than the one signed in with
	}
	return nil
}

// certificateLogin is POST /api/login/certificate {"otp", "mfa_remember"}:
// the certificate the request presents signs its person in.
func (s *Server) certificateLogin(w http.ResponseWriter, r *http.Request) {
	if s.clientCert == nil {
		writeError(w, http.StatusServiceUnavailable, errNoCertificateSignIn.Error())
		return
	}
	var in struct {
		OTP         string `json:"otp"`
		MFARemember string `json:"mfa_remember"`
	}
	if r.ContentLength != 0 && !readJSON(w, r, &in) {
		return
	}
	chain, source := s.presentedCertificate(r)
	id, err := s.clientCert.Verify(chain)
	if err != nil {
		// Nobody the certificate names yet: the placeholder actor.
		s.auditAs(r.Context(), "unknown", "login.failed", fmt.Sprintf("reason:%s source:certificate via:%s remote:%s", clientcert.Reason(err), orDash(source), r.RemoteAddr))
		writeError(w, http.StatusUnauthorized, "no good client certificate was presented")
		return
	}
	name := auth.CanonicalName(id.Name)
	if s.signInNameRefused(r.Context(), name, "certificate", r.RemoteAddr) {
		writeError(w, http.StatusForbidden, "this account's name cannot be used with PAMv2; ask an administrator")
		return
	}
	// The certificate names a person; it confers nothing a row does not: a
	// name with no row has no role here.
	u, err := s.store.GetUserByUsername(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		s.auditAs(r.Context(), auditField(name, 64), "login.failed", "reason:no-such-person source:certificate cert:"+id.SHA256[:16]+" remote:"+r.RemoteAddr)
		writeError(w, http.StatusUnauthorized, "no good client certificate was presented")
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	p, err := s.resolver.PrincipalForRole(r.Context(), u.Username, u.Role)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "no good client certificate was presented")
		return
	}
	p.CertSHA256 = id.SHA256
	ttl := s.loginLifetime()
	// No longer than the certificate: a second short, since the session's
	// clock starts a moment after this one and a certificate's is whole seconds.
	if until := time.Until(id.NotAfter) - time.Second; until < ttl {
		ttl = until
	}
	factor := "certificate"
	if !s.clientCertMFA {
		enr, mfaErr := s.store.GetMFAEnrollment(r.Context(), p.Name)
		if mfaErr != nil && !errors.Is(mfaErr, store.ErrNotFound) {
			storeError(w, mfaErr)
			return
		}
		switch {
		case mfaErr == nil && enr.Confirmed && s.mfaRemembered(r.Context(), p, in.MFARemember):
			factor = "remembered"
		case mfaErr == nil && enr.Confirmed:
			if in.OTP == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "multi-factor code required", "mfa_required": true})
				return
			}
			if !s.checkSecondFactor(r.Context(), p.Name, enr, in.OTP) {
				s.auditAs(r.Context(), p.Name, "login.failed", "reason:mfa source:certificate remote:"+r.RemoteAddr)
				writeError(w, http.StatusUnauthorized, "invalid multi-factor code")
				return
			}
			factor = "totp"
		case s.rt().mfaRequired:
			writeError(w, http.StatusForbidden, "this deployment requires a second factor: sign in with your password once to enrol one")
			return
		default:
			factor = "none"
		}
	}
	token, sess, err := s.issueSessionCert(r, p, ttl, id.SHA256)
	if err != nil {
		storeError(w, err)
		return
	}
	setActor(r.Context(), p.Name)
	s.audit(withPrincipal(r.Context(), p), "login", fmt.Sprintf("user:%s role:%s source:certificate via:%s cert:%s mfa:%s", p.Name, p.Role, source, id.SHA256[:16], factor))
	out := map[string]any{"token": token, "username": p.Name, "role": p.Role, "expires_at": sess.ExpiresAt}
	if factor == "totp" {
		s.rememberMFA(r.Context(), p, out)
	}
	writeJSON(w, http.StatusCreated, out)
}

// issueSessionCert is issueSessionTTL for a session bound to a certificate.
func (s *Server) issueSessionCert(r *http.Request, p *auth.Principal, ttl time.Duration, sha string) (string, store.Session, error) {
	return s.issueSessionWith(r.Context(), p, "", ttl, nil, sha)
}
