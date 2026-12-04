package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/dpop"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 65 — credentials that are not bearers. An agent key or a workload
// token is a bearer: whoever copies it out of a config file, a log or a
// compromised developer machine is the agent, from anywhere, until somebody
// notices. An agent bound with `dpop: required`, or a token its issuer bound
// to a key (`cnf.jkt`), is accepted only with a DPoP proof (RFC 9449): a JWT
// made for this one request, signed with a private key the client never
// sends. The copy without the key is refused.
//
// The profile is the RFC's for both kinds of credential: `Authorization: DPoP
// <credential>` and `DPoP: <proof>`. A bound credential presented as a
// bearer is refused, with a proof or without.

// schemeDPoP and schemeBearer are the two ways a credential arrives.
const (
	schemeBearer = "bearer"
	schemeDPoP   = "dpop"
)

// credentialOf splits an Authorization header into its scheme and the
// credential, "" for a header that is neither.
func credentialOf(h string) (scheme, credential string) {
	name, rest, ok := strings.Cut(strings.TrimSpace(h), " ")
	if !ok {
		return "", ""
	}
	switch strings.ToLower(name) {
	case schemeBearer:
		return schemeBearer, strings.TrimSpace(rest)
	case schemeDPoP:
		return schemeDPoP, strings.TrimSpace(rest)
	}
	return "", ""
}

// doorURL is the URL a proof must have been made for, as PAMvMCP knows it:
// the MCP resource the operator named (PAM_OAUTH_RESOURCE), or the MCP
// endpoint as agents reach it (PAM_MCP_URL). It is never taken from the
// request (gap G78): the Host header is the sender's word, and a proof an
// agent was lured into making for another server would be good here for
// whoever relayed it under that server's name. With neither set, the one
// address taken from the request is this machine's own, a loopback host, as
// a development run has it; anywhere else there is no address to hold a
// proof to, and "" is returned.
func (s *Server) doorURL(r *http.Request) string {
	switch {
	case s.opts.OAuthResource != "":
		return s.opts.OAuthResource
	case s.opts.MCPURL != "":
		return s.opts.MCPURL
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + r.URL.Path
}

// errProofState is a proof that could not be checked for replay: neither
// accepted nor refused, the request is answered 503.
var errProofState = errors.New("the record of used proofs is unavailable")

// proven holds a request to its proof of possession. It returns "" when the
// identity needs none or the proof is good, in which case the identity is
// marked proven; otherwise why the request is refused. The scheme and the
// identity must agree: a credential that is bound arrives as DPoP with a
// proof, and one that is not arrives as a bearer.
func (s *Server) proven(r *http.Request, id *agentid.Identity, scheme, credential string) (string, error) {
	if !id.ProofRequired {
		if scheme == schemeDPoP {
			return "a credential that is bound to no key was presented as DPoP", nil
		}
		return "", nil
	}
	if scheme != schemeDPoP {
		return "a credential bound to a key was presented as a bearer", nil
	}
	if id.ProofJKT == "" {
		// Required, and no key to hold a proof to: a token with no cnf.jkt
		// for an agent that must prove possession, or a delegated bearer for
		// one bound by its token.
		return "the credential names no key a proof could be by", nil
	}
	proofs := r.Header.Values("DPoP")
	if len(proofs) != 1 {
		return fmt.Sprintf("%d DPoP headers, want one", len(proofs)), nil
	}
	door := s.doorURL(r)
	if door == "" {
		return "no address to hold a proof to: set PAM_MCP_URL to the MCP endpoint as agents reach it (or PAM_OAUTH_RESOURCE)", nil
	}
	p, err := dpop.Verify(proofs[0], r.Method, door, credential, time.Now())
	if err != nil {
		return err.Error(), nil
	}
	if p.JKT != id.ProofJKT {
		return "the proof is by another key than the credential is bound to", nil
	}
	// Used once: the proof's own window bounds how long it is remembered.
	switch err := s.store.SpendDPoPProof(r.Context(), p.JKT, p.JTI, p.Expiry()); {
	case errors.Is(err, store.ErrConflict):
		return "the proof was used before", nil
	case err != nil:
		return "", errProofState
	}
	id.Proven = true
	return "", nil
}

// proofRefused records a refused proof under the agent the credential is:
// a valid key or token that arrived without the key it is bound to is what a
// stolen credential looks like. One row and one alert a minute per agent;
// the answer to the caller says nothing.
func (s *Server) proofRefused(ctx context.Context, id *agentid.Identity, ip, why string) {
	if !s.proofMemo.due(id.AgentName, time.Now()) {
		return
	}
	s.audit(ctx, id.AgentName, store.ActionProofRefused, fmt.Sprintf("owner:%s ip:%s reason:%s", broker.Field(id.OnBehalfOf, 64), broker.Field(ip, 64), broker.Field(why, 200)))
	s.alert(ctx, store.ActionProofRefused, id.AgentName, "a credential bound to a key arrived without a good proof of it: "+broker.Field(why, 120))
}

// agentDPoP is the proof binding of an agent as the API takes it: whether a
// proof is required and, for a key agent, the key it must be by, as a JWK or
// as its thumbprint.
type agentDPoP struct {
	Required bool           `json:"required"`
	JKT      string         `json:"jkt"`
	JWK      map[string]any `json:"jwk"`
}

// resolve turns the binding into what the row keeps, for an agent that is
// bound to an issuer (bound) or holds a key: required and the thumbprint. A
// key agent that must prove possession names its key; an agent bound to an
// issuer does not, because its token does.
func (d *agentDPoP) resolve(bound bool) (required bool, jkt string, problem string) {
	if d == nil {
		return false, "", ""
	}
	jkt = strings.TrimSpace(d.JKT)
	if d.JWK != nil {
		raw, err := json.Marshal(d.JWK)
		if err != nil {
			return false, "", "dpop.jwk is not a JWK"
		}
		if _, err := jwtid.PublicJWK(raw); err != nil {
			return false, "", "dpop.jwk must be a public RSA (2048 bits or more), P-256 or Ed25519 key, with no private member"
		}
		thumb, err := jwtid.Thumbprint(raw)
		if err != nil {
			return false, "", "dpop.jwk is not a JWK a thumbprint can be made of"
		}
		if jkt != "" && jkt != thumb {
			return false, "", "dpop.jkt is not the thumbprint of dpop.jwk; give one of them"
		}
		jkt = thumb
	}
	switch {
	case !d.Required && jkt != "":
		return false, "", "dpop names a key but is not required; set dpop.required, or leave dpop out"
	case !d.Required:
		return false, "", ""
	case bound && jkt != "":
		return false, "", "an agent bound to an issuer proves the key its token names (cnf.jkt): leave dpop.jkt and dpop.jwk out"
	case bound:
		return true, "", ""
	case !jwtid.ValidThumbprint(jkt):
		return false, "", "dpop.required on a key agent needs the key its proofs are by: dpop.jwk (the public key) or dpop.jkt (its RFC 7638 thumbprint)"
	}
	return true, jkt, ""
}

// setAgentDPoP is POST /api/agents/{id}/dpop {required, jkt | jwk}: bind an
// existing agent to a proof key, change the key, or make it a bearer again.
func (s *Server) setAgentDPoP(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var in agentDPoP
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	k, err := s.store.GetAgentKey(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "agent not found")
		return
	}
	if k.RetiredAt != nil {
		writeError(w, http.StatusConflict, "agent is retired")
		return
	}
	required, jkt, problem := in.resolve(k.Bound())
	if problem != "" {
		writeError(w, http.StatusBadRequest, problem)
		return
	}
	was := k.DPoPRequired
	if err := s.store.SetAgentKeyDPoP(r.Context(), id, required, jkt); err != nil {
		writeError(w, storeStatus(err), "store error")
		return
	}
	// A credential that stops being bound to a key is a control taken away:
	// on record or not done.
	p := principalFrom(r.Context())
	if err := s.mustAudit(r.Context(), p.Name, store.ActionAgentUpdated, fmt.Sprintf("agent:%s id:%d %s", k.Name, id, dpopDetail(required, jkt))); err != nil {
		_ = s.store.SetAgentKeyDPoP(r.Context(), id, was, k.DPoPJKT)
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the agent was not changed")
		return
	}
	k.DPoPRequired, k.DPoPJKT = required, jkt
	writeJSON(w, http.StatusOK, k)
}

// dpopDetail is how a row says an agent's proof binding.
func dpopDetail(required bool, jkt string) string {
	switch {
	case !required:
		return "dpop:off"
	case jkt == "":
		return "dpop:required key:token"
	}
	return "dpop:required jkt:" + jkt
}

// SweepProofs forgets the proofs too old to be presented again; main's
// minute ticker calls it.
func SweepProofs(ctx context.Context, st store.Store, now time.Time) (int, error) {
	return st.SweepDPoPProofs(ctx, now)
}
