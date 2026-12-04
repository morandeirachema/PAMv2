// Package dpop verifies proofs of possession (RFC 9449, "DPoP"): a short
// JWT a client signs for one request with a private key it never sends,
// carrying the public key, the method, the URL, and a hash of the credential
// it accompanies. A credential bound to that key is then useless to whoever
// copies it without the key: PAMvMCP's answer to a harvested agent key or
// token (Phase 65).
//
// Verify checks everything about a proof that can be checked from the request
// alone. Two things are the caller's: that the proof's key is the one the
// credential is bound to (Proof.JKT), and that the proof was not used before
// (Proof.JTI, spent in a store every replica shares).
//
// What this package does not do: issue or request server nonces (RFC 9449
// §8). A proof is held to a short window by its `iat` and is single-use
// within it.
package dpop

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
)

const (
	// Type is the `typ` of a proof (RFC 9449 §4.2).
	Type = "dpop+jwt"
	// Window is how old a proof may be when it arrives, and Skew how far in
	// the future its clock may run. A proof is remembered, to refuse its
	// replay, for both.
	Window = 60 * time.Second
	Skew   = 30 * time.Second
	// maxProofBytes bounds the header value; maxJTI the identifier kept.
	maxProofBytes = 8 << 10
	maxJTI        = 128
)

// ErrInvalid is what every refusal wraps; the message says why, for the log.
var ErrInvalid = errors.New("dpop: proof not accepted")

// Proof is a verified proof: the thumbprint of the key that signed it, its
// identifier, and when it says it was made.
type Proof struct {
	JKT      string
	JTI      string
	IssuedAt time.Time
}

// Expiry is when the proof stops being acceptable: its replay is refused by
// its `iat` after that, so it need be remembered no longer.
func (p *Proof) Expiry() time.Time { return p.IssuedAt.Add(Window + Skew) }

// Hash is the `ath` of a credential: the base64url SHA-256 of its ASCII form
// (RFC 9449 §4.2).
func Hash(credential string) string {
	sum := sha256.Sum256([]byte(credential))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Verify checks a proof presented with a request: a compact JWS typed
// dpop+jwt, signed (ES256, EdDSA or RS256) by the public key in its own
// header; made for this method and this URL, query and fragment aside; made
// within the window; carrying an identifier; and bound to this credential by
// its hash. Every failure wraps ErrInvalid.
func Verify(proof, method, requestURL, credential string, now time.Time) (*Proof, error) {
	fail := func(format string, a ...any) (*Proof, error) {
		return nil, fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, a...)...)
	}
	if proof == "" {
		return fail("no proof")
	}
	if len(proof) > maxProofBytes {
		return fail("proof too long")
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return fail("not a compact JWS")
	}
	rawHeader, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	rawClaims, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return fail("encoding")
	}
	var h struct {
		Typ  string          `json:"typ"`
		Alg  string          `json:"alg"`
		JWK  json.RawMessage `json:"jwk"`
		Crit json.RawMessage `json:"crit"`
	}
	if err := json.Unmarshal(rawHeader, &h); err != nil {
		return fail("header")
	}
	if strings.ToLower(h.Typ) != Type {
		return fail("typ is %q, not %s", clip(h.Typ), Type)
	}
	if len(h.Crit) > 0 {
		return fail("the proof requires header extensions (crit)")
	}
	if len(h.JWK) == 0 {
		return fail("no key in the header")
	}
	key, err := jwtid.PublicJWK(h.JWK)
	if err != nil {
		return fail("%v", err)
	}
	// The signature first: nothing the proof says is read before the key in
	// it is shown to have signed it. jwtid refuses every algorithm that is
	// not asymmetric, `none` included.
	if err := jwtid.CheckSignature(h.Alg, key, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return fail("signature (%s)", clip(h.Alg))
	}
	var c struct {
		JTI string  `json:"jti"`
		HTM string  `json:"htm"`
		HTU string  `json:"htu"`
		IAT *int64  `json:"iat"`
		ATH *string `json:"ath"`
	}
	if err := json.Unmarshal(rawClaims, &c); err != nil {
		return fail("claims")
	}
	if c.JTI == "" || len(c.JTI) > maxJTI {
		return fail("no usable jti")
	}
	if c.HTM != method {
		return fail("made for method %q, not %s", clip(c.HTM), method)
	}
	if !sameURL(c.HTU, requestURL) {
		return fail("made for %q, not %s", clip(c.HTU), requestURL)
	}
	if c.IAT == nil {
		return fail("no iat")
	}
	iat := time.Unix(*c.IAT, 0).UTC()
	if iat.After(now.Add(Skew)) || now.Sub(iat) > Window {
		return fail("made at %s, outside the window", iat.Format(time.RFC3339))
	}
	if c.ATH == nil || *c.ATH != Hash(credential) {
		return fail("not made for the credential it came with (ath)")
	}
	jkt, err := jwtid.Thumbprint(h.JWK)
	if err != nil {
		return fail("%v", err)
	}
	return &Proof{JKT: jkt, JTI: c.JTI, IssuedAt: iat}, nil
}

// sameURL compares a proof's htu with the request's URL as RFC 9449 §4.3
// has it: query and fragment aside, scheme and host without regard to case,
// a default port the same as none.
func sameURL(htu, request string) bool {
	a, b := canonical(htu), canonical(request)
	return a != "" && a == b
}

func canonical(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	if strings.Contains(u.Hostname(), ":") { // an IPv6 literal keeps its brackets
		host = "[" + strings.ToLower(u.Hostname()) + "]"
		if port != "" {
			host += ":" + port
		}
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}
