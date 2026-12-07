package api

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain/legacy"
)

// The chain this server's own broker wrote until PAMv2's Phase 5, when that
// broker gave way to the agent broker. Nothing writes it any more; these
// read it, so its records stay listable and verifiable until Phase 6 makes
// the two trails one.

// listBrokerAudit returns recent broker audit events (oldest-first, chain order).
func (s *Server) listBrokerAudit(w http.ResponseWriter, r *http.Request) {
	// Clamped so the HTTP listing can't request the entire chain in one response;
	// chain verification has its own endpoints (/v1/audit/verify, /v1/audit/head).
	events, err := s.store.ListBrokerAudit(r.Context(), queryLimit(r, 100, 500))
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, events)
}

// verifyBrokerAudit walks the broker audit chain and reports whether it is intact:
// the HMAC chain reproduces, every in-chain signed checkpoint verifies against a
// trusted key, and — when ?min_entries=N is supplied (from a previously archived
// checkpoint count) — the chain has not been tail-truncated below that floor.
func (s *Server) verifyBrokerAudit(w http.ResponseWriter, r *http.Request) {
	var minEntries int64
	if q := r.URL.Query().Get("min_entries"); q != "" {
		n, err := strconv.ParseInt(q, 10, 64)
		if err != nil || n < 0 {
			writeError(w, http.StatusUnprocessableEntity, "min_entries must be a non-negative integer")
			return
		}
		minEntries = n
	}
	res, err := s.auditChain.VerifyFloor(r.Context(), minEntries)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// brokerAuditJWKS publishes the ed25519 public keys trusted to sign audit
// checkpoints (current + rotated-out predecessors) as a JWKS, so an external
// auditor can verify an archived checkpoint's signature across a signing-key
// rotation. Requires CapReadAudit.
func (s *Server) brokerAuditJWKS(w http.ResponseWriter, r *http.Request) {
	keys := s.auditChain.TrustedKeys()
	jwks := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		jwks = append(jwks, map[string]any{
			"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
			"kid": legacy.KeyID(k),
			"x":   base64.RawURLEncoding.EncodeToString(k),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": jwks})
}

// brokerAuditHead returns a signed checkpoint anchoring the chain, for offline
// truncation detection.
func (s *Server) brokerAuditHead(w http.ResponseWriter, r *http.Request) {
	cp, err := s.auditChain.Head(r.Context(), time.Now())
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cp)
}
