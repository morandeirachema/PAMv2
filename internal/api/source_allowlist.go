package api

import (
	"net/http"
	"sync"
	"time"

	"github.com/morandeirachema/pamv1/internal/auth"
)

// A source-network allowlist for the whole deployment (Phase 313), after
// BeyondTrust Pathfinder 26.09: the organisation's trusted address ranges,
// required on top of credentials and MFA. PAM_SOURCE_ALLOWLIST.
//
// Per-user allowlists (Phase 118) bound an account; this bounds the
// deployment. It applies to every route — sign-in, the machine APIs under
// /v1, the guest links — not only to signed-in requests, because a network
// that may not reach PAMv1 should not be able to try a password either. Only
// the health probes are exempt: a load balancer or kubelet asks them from
// wherever it runs. The session proxies apply the same list in admit().
//
// Break-glass is exempt here as everywhere: an emergency may come from any
// network, and it is loudly audited on its own account. It is recognised by
// the key alone, before any other part of the request is read.
type sourceAllowlist struct {
	cidrs string

	mu        sync.Mutex
	lastAudit map[string]time.Time // one audit row per source per minute
}

// sourceAuditEvery bounds how often one source's refusals reach the trail: a
// scan from outside must not be able to write the audit log full.
const sourceAuditEvery = time.Minute

// shouldAudit reports whether a refusal from ip is the first in this minute,
// and records it.
func (a *sourceAllowlist) shouldAudit(ip string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if last, ok := a.lastAudit[ip]; ok && now.Sub(last) < sourceAuditEvery {
		return false
	}
	if len(a.lastAudit) > 10000 {
		a.lastAudit = map[string]time.Time{} // bounded; a flood resets it
	}
	a.lastAudit[ip] = now
	return true
}

// sourceExempt are the paths answered from any network.
var sourceExempt = map[string]bool{"/healthz": true, "/readyz": true}

// withSourceAllowlist refuses, with 403, every request from outside
// PAM_SOURCE_ALLOWLIST except the health probes and a break-glass key.
func (s *Server) withSourceAllowlist(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if s.sourceAllow.cidrs == "" || sourceExempt[r.URL.Path] || auth.IPAllowed(s.sourceAllow.cidrs, ip) || s.isBreakGlassKey(r) {
			next.ServeHTTP(w, r)
			return
		}
		if s.sourceAllow.shouldAudit(ip, time.Now()) {
			s.auditAs(r.Context(), "network:"+ip, "access.source_denied", "path:"+auditField(r.URL.Path, 200)+" reason:source-network-not-allowed")
		}
		writeError(w, http.StatusForbidden, "this network may not reach PAMv1")
	})
}

// isBreakGlassKey reports whether the request presents the break-glass key in
// X-API-Key. The resolver makes the comparison, against the key's hash and in
// constant time, exactly as it does for every authenticated request.
func (s *Server) isBreakGlassKey(r *http.Request) bool {
	key := r.Header.Get("X-API-Key")
	if key == "" || s.resolver == nil {
		return false
	}
	p, err := s.resolver.Resolve(r.Context(), key)
	return err == nil && p != nil && p.BreakGlass
}
