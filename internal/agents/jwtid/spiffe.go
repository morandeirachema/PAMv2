package jwtid

import (
	"encoding/json"
	"strings"
	"time"
)

// Phase 62 — SPIFFE bundles. A SPIFFE trust domain publishes its authorities
// as a bundle: a JWK Set in which each key says what it is for, `x509-svid`
// or `jwt-svid` (SPIFFE Trust Domain and Bundle §4), with how often to read
// it again. An issuer declared `spiffe: {trust_domain: …}` takes its keys
// from the bundle, so a JWT-SVID verifies without SPIRE's OIDC discovery
// provider in front of it; and its tokens are held to what a JWT-SVID is
// (JWT-SVID §3): a named key, an algorithm of the SPIFFE set, a subject that
// is a SPIFFE ID of that trust domain. `iss` is optional there, so a token
// without one is matched by its subject's trust domain.

// SPIFFE is an issuer's trust domain (the name alone: `example.org`).
type SPIFFE struct {
	TrustDomain string `yaml:"trust_domain"`
	// X509 has the agents' door take X.509-SVIDs of this trust domain too
	// (PAMv2's Phase 19): an agent presents one as its TLS client certificate,
	// verified by the bundle's `x509-svid` authorities, bound as a JWT-SVID
	// with the same SPIFFE ID is, and recorded as proof:mtls.
	X509 bool `yaml:"x509"`
}

// useJWTSVID is the `use` of a bundle key that verifies JWT-SVIDs.
const useJWTSVID = "jwt-svid"

// useX509SVID is the `use` of a bundle key that is an X.509 authority.
const useX509SVID = "x509-svid"

const (
	// A bundle's refresh hint is honoured between these: never so often that
	// the bundle endpoint is asked on every token (refreshEvery spaces the
	// attempts anyway), never so seldom that a withdrawn key outlives what
	// any other issuer's would (gap G74).
	minBundleAge = time.Minute
	maxBundleAge = keyMaxAge

	spiffeScheme = "spiffe://"
	maxSPIFFEID  = 2048
	maxTrustName = 255
)

// refreshHint reads `spiffe_refresh_hint` (seconds) into how long the bundle
// serves, held to the bounds; zero when the bundle names none, or names
// something that is not a number.
func refreshHint(raw json.RawMessage) time.Duration {
	var secs float64
	if !present(raw) || json.Unmarshal(raw, &secs) != nil {
		return 0
	}
	switch {
	case secs < minBundleAge.Seconds():
		return minBundleAge
	case secs > maxBundleAge.Seconds():
		return maxBundleAge
	}
	return time.Duration(secs * float64(time.Second))
}

// validTrustDomain holds a configured trust domain to the SPIFFE ID
// standard's (§2.1): lower-case letters, digits, dots, dashes, underscores.
func validTrustDomain(td string) bool {
	if td == "" || len(td) > maxTrustName {
		return false
	}
	for _, r := range td {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// trustDomainOf is the trust domain a subject claims to be of, or "" when it
// is not shaped as a SPIFFE ID with a path. It selects which bundle must have
// signed the token and proves nothing by itself.
func trustDomainOf(sub string) string {
	rest, ok := strings.CutPrefix(sub, spiffeScheme)
	if !ok {
		return ""
	}
	td, path, ok := strings.Cut(rest, "/")
	if !ok || path == "" || !validTrustDomain(td) {
		return ""
	}
	return td
}

// spiffeIDIn reports whether sub is a workload's SPIFFE ID in the trust
// domain (SPIFFE ID §2): that domain exactly, and a path of segments made of
// letters, digits, dots, dashes and underscores, none empty and none `.` or
// `..`.
func spiffeIDIn(sub, trustDomain string) bool {
	if len(sub) > maxSPIFFEID {
		return false
	}
	path, ok := strings.CutPrefix(sub, spiffeScheme+trustDomain+"/")
	if !ok {
		return false
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, r := range seg {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			default:
				return false
			}
		}
	}
	return true
}

// SPIFFE reports the trust domain of an issuer declared `spiffe:`, and
// whether it is one, for the registry: an agent of such an issuer is bound to
// a SPIFFE ID of that trust domain or to nothing a token could carry.
func (v *Verifier) SPIFFE(issuer string) (string, bool) {
	if v == nil {
		return "", false
	}
	st, ok := v.issuers[issuer]
	if !ok || st.cfg.SPIFFE == nil {
		return "", false
	}
	return st.cfg.SPIFFE.TrustDomain, true
}

// SPIFFEID reports whether sub is a SPIFFE ID of the trust domain.
func SPIFFEID(sub, trustDomain string) bool { return spiffeIDIn(sub, trustDomain) }
