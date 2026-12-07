// Package clientkey is PAMvMCP's identity as an OAuth client of the servers
// it logs in to (Phase 56). An authorization server that supports Client ID
// Metadata Documents (MCP 2026-07-28) takes PAMvMCP's client_id to be the URL
// of a document PAMvMCP publishes, and PAMvMCP authenticates at its token
// endpoint with a JWT it signs (RFC 7523, private_key_jwt) instead of a
// secret the server issued: a login holds no client secret at all.
//
// This package is the key (ES256, P-256), its public JWK and RFC 7638
// thumbprint, the assertion, and the document. Where the key is kept (under
// custody, rotatable) is the api's.
package clientkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The paths, under PAM_PUBLIC_URL, of the document and of the key set it
// names.
const (
	DocumentPath = "/oauth/client.json"
	JWKSPath     = "/oauth/jwks.json"
)

// AssertionType is the client_assertion_type of a JWT client assertion
// (RFC 7523 §2.2).
const AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// AssertionTTL is how long an assertion is good for: long enough to reach
// the token endpoint, short enough that one seen in transit is soon useless.
const AssertionTTL = time.Minute

// Key is one signing key.
type Key struct {
	// ID is the key's RFC 7638 thumbprint, its `kid`.
	ID   string
	priv *ecdsa.PrivateKey
}

// Generate makes a new key and returns it as text to be sealed: the PKCS#8
// encoding, in base64.
func Generate() (string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// Parse reads a key Generate made. Anything but a P-256 ECDSA key is refused.
func Parse(text string) (*Key, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil {
		return nil, errors.New("clientkey: not base64")
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("clientkey: not a PKCS#8 key")
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P256() {
		return nil, errors.New("clientkey: not a P-256 key")
	}
	key := &Key{priv: priv}
	key.ID = thumbprint(key.coordinates())
	return key, nil
}

func (k *Key) coordinates() (x, y string) {
	pub, err := k.priv.PublicKey.ECDH()
	if err != nil {
		return "", "" // a P-256 key Parse accepted always converts
	}
	b := pub.Bytes() // 0x04 || X(32) || Y(32)
	return base64.RawURLEncoding.EncodeToString(b[1:33]), base64.RawURLEncoding.EncodeToString(b[33:65])
}

// thumbprint is the RFC 7638 thumbprint of an EC public key: SHA-256 over
// the required members in lexical order, without whitespace.
func thumbprint(x, y string) string {
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// JWK is the public half as a JSON Web Key, for the key set.
func (k *Key) JWK() map[string]any {
	x, y := k.coordinates()
	return map[string]any{"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": k.ID, "use": "sig", "alg": "ES256"}
}

// AssertionTyp is the explicit type of a client assertion (RFC 10070).
const AssertionTyp = "client-authentication+jwt"

// Assertion is a client assertion (RFC 7523 §3, as RFC 10070 updates it):
// the client is the issuer and the subject, the audience is the
// authorization server named by its issuer identifier alone, and it is good
// for AssertionTTL from now, once (its jti).
func (k *Key) Assertion(clientID, audience string, now time.Time) (string, error) {
	if clientID == "" || audience == "" {
		return "", errors.New("clientkey: an assertion needs a client and an audience")
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	// Explicitly typed (RFC 10070), so it can be taken for no other JWT.
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": k.ID, "typ": AssertionTyp})
	claims, _ := json.Marshal(map[string]any{
		"iss": clientID, "sub": clientID, "aud": audience,
		"iat": now.Unix(), "exp": now.Add(AssertionTTL).Unix(), "jti": hex.EncodeToString(jti),
	})
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Document is PAMvMCP's Client ID Metadata Document for publicURL: its
// client_id is the document's own URL, its one redirect URI the login
// callback, and it authenticates with private_key_jwt against the key set
// published beside it. It names no secret: there is none.
func Document(publicURL, redirectURI string) map[string]any {
	base := strings.TrimRight(publicURL, "/")
	return map[string]any{
		"client_id":                       base + DocumentPath,
		"client_name":                     "PAMv2 agent broker",
		"client_uri":                      base + "/",
		"redirect_uris":                   []string{redirectURI},
		"grant_types":                     []string{"authorization_code", "refresh_token"},
		"response_types":                  []string{"code"},
		"token_endpoint_auth_method":      "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"jwks_uri":                        base + JWKSPath,
		"application_type":                "web",
	}
}

// ClientID is the client_id a Client ID Metadata Document at publicURL gives
// PAMvMCP.
func ClientID(publicURL string) string { return strings.TrimRight(publicURL, "/") + DocumentPath }

// KeySet is the JWKS of keys.
func KeySet(keys []*Key) map[string]any {
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.JWK())
	}
	return map[string]any{"keys": out}
}

// String names the key without its material.
func (k *Key) String() string { return fmt.Sprintf("clientkey(%s)", k.ID) }
