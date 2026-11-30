// Package jwtidtest is an in-process token issuer for tests: it generates
// RSA, P-256 and Ed25519 signing keys, serves them as a JWKS over an
// httptest server, mints tokens with any claims the test asks for, and can
// rotate a key so the verifier's refresh path is exercised against a real
// endpoint rather than a stub.
package jwtidtest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Issuer is a test issuer. URL is both the `iss` claim and the JWKS host.
type Issuer struct {
	URL      string
	Audience string
	srv      *httptest.Server
	mu       sync.Mutex
	rsaKey   *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
	edKey    ed25519.PrivateKey
	rsaKid   string
	ecKid    string
	edKid    string
	fetches  atomic.Int64
	disabled atomic.Bool
	delay    atomic.Int64 // nanoseconds the JWKS endpoint waits before answering
	op       openID       // the OpenID provider (oidc.go), off until OpenID is called
}

// New starts an issuer serving its JWKS at <URL>/jwks.
func New(t *testing.T, audience string) *Issuer {
	t.Helper()
	is := &Issuer{Audience: audience, rsaKid: "rsa-1", ecKid: "ec-1", edKid: "ed-1"}
	is.rotate(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		is.fetches.Add(1)
		if d := time.Duration(is.delay.Load()); d > 0 {
			select {
			case <-time.After(d):
			case <-r.Context().Done():
				return
			}
		}
		if is.disabled.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(is.jwks())
	})
	is.serveOpenID(mux)
	is.srv = httptest.NewServer(mux)
	t.Cleanup(is.srv.Close)
	is.URL = is.srv.URL
	return is
}

// JWKSURL is where the verifier fetches the keys.
func (is *Issuer) JWKSURL() string { return is.URL + "/jwks" }

// Fetches counts JWKS requests the verifier made.
func (is *Issuer) Fetches() int64 { return is.fetches.Load() }

// SetDown makes the JWKS endpoint answer 503 (or not).
func (is *Issuer) SetDown(down bool) { is.disabled.Store(down) }

// SetDelay makes the JWKS endpoint wait d before answering (a slow issuer).
func (is *Issuer) SetDelay(d time.Duration) { is.delay.Store(int64(d)) }

// Rotate replaces every signing key and bumps the key ids, as a real issuer
// does; tokens signed by the old keys no longer verify.
func (is *Issuer) Rotate(t *testing.T) {
	t.Helper()
	is.mu.Lock()
	defer is.mu.Unlock()
	is.rsaKid += "r"
	is.ecKid += "r"
	is.edKid += "r"
	is.rotate(t)
}

func (is *Issuer) rotate(t *testing.T) {
	t.Helper()
	var err error
	if is.rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		t.Fatal(err)
	}
	if is.ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if _, is.edKey, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
}

// JWKS renders the current key set.
func (is *Issuer) JWKS() []byte {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.jwks()
}

func (is *Issuer) jwks() []byte {
	b := func(x []byte) string { return base64.RawURLEncoding.EncodeToString(x) }
	pt, err := is.ecKey.PublicKey.Bytes() // 0x04 ‖ X ‖ Y
	if err != nil {
		panic("jwtidtest: " + err.Error())
	}
	keys := []map[string]string{
		{"kty": "RSA", "kid": is.rsaKid, "use": "sig", "alg": "RS256", "n": b(is.rsaKey.N.Bytes()), "e": b(big.NewInt(int64(is.rsaKey.E)).Bytes())},
		{"kty": "EC", "kid": is.ecKid, "use": "sig", "alg": "ES256", "crv": "P-256", "x": b(pt[1:33]), "y": b(pt[33:65])},
		{"kty": "OKP", "kid": is.edKid, "use": "sig", "alg": "EdDSA", "crv": "Ed25519", "x": b(is.edKey.Public().(ed25519.PublicKey))},
		{"kty": "RSA", "kid": "enc-1", "use": "enc", "n": b(is.rsaKey.N.Bytes()), "e": b(big.NewInt(int64(is.rsaKey.E)).Bytes())},
	}
	out, _ := json.Marshal(map[string]any{"keys": keys})
	return out
}

// Claims is what Token mints; zero fields are omitted, so a test can leave
// `exp` out to prove it is required.
type Claims struct {
	Iss string
	Sub string
	Aud any // string or []string
	Exp time.Time
	Nbf time.Time
	Iat time.Time
	// Extra is merged into the payload as is: a `scope` string, an `scp`
	// array, anything a test needs the token to carry.
	Extra map[string]any
}

// Token mints a token with alg RS256, ES256 or EdDSA for the issuer's
// current key of that type. A missing Iss defaults to the issuer's URL, a
// missing Aud to its audience, a missing Exp to five minutes from now.
func (is *Issuer) Token(t *testing.T, alg string, c Claims) string {
	t.Helper()
	is.mu.Lock()
	defer is.mu.Unlock()
	if c.Iss == "" {
		c.Iss = is.URL
	}
	if c.Aud == nil {
		c.Aud = is.Audience
	}
	if c.Exp.IsZero() {
		c.Exp = time.Now().Add(5 * time.Minute)
	}
	payload := map[string]any{"iss": c.Iss, "sub": c.Sub, "aud": c.Aud, "exp": c.Exp.Unix()}
	if !c.Nbf.IsZero() {
		payload["nbf"] = c.Nbf.Unix()
	}
	if !c.Iat.IsZero() {
		payload["iat"] = c.Iat.Unix()
	}
	for k, v := range c.Extra {
		payload[k] = v
	}
	var kid string
	switch alg {
	case "RS256":
		kid = is.rsaKid
	case "ES256":
		kid = is.ecKid
	case "EdDSA":
		kid = is.edKid
	default:
		kid = "none"
	}
	return is.sign(t, alg, kid, payload)
}

// TokenNoExp mints a token without an expiry claim.
func (is *Issuer) TokenNoExp(t *testing.T, sub string) string {
	t.Helper()
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.sign(t, "RS256", is.rsaKid, map[string]any{"iss": is.URL, "sub": sub, "aud": is.Audience})
}

// TokenUnsigned mints an `alg: none` token with the issuer's claims.
func (is *Issuer) TokenUnsigned(t *testing.T, sub string) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
	p, _ := json.Marshal(map[string]any{"iss": is.URL, "sub": sub, "aud": is.Audience, "exp": time.Now().Add(time.Minute).Unix()})
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p) + "."
}

// TokenWithKid signs with the RSA key but declares another kid.
func (is *Issuer) TokenWithKid(t *testing.T, sub, kid string) string {
	t.Helper()
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.sign(t, "RS256", kid, map[string]any{"iss": is.URL, "sub": sub, "aud": is.Audience, "exp": time.Now().Add(time.Minute).Unix()})
}

// fatal is what sign reports a failure to: a test, or the token endpoint's
// panicT, which has none.
type fatal interface {
	Helper()
	Fatal(args ...any)
	Fatalf(format string, args ...any)
}

func (is *Issuer) sign(t fatal, alg, kid string, payload map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	body, _ := json.Marshal(payload)
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(body)
	var sig []byte
	var err error
	switch alg {
	case "RS256":
		sum := sha256.Sum256([]byte(input))
		sig, err = rsa.SignPKCS1v15(rand.Reader, is.rsaKey, crypto.SHA256, sum[:])
	case "ES256":
		sum := sha256.Sum256([]byte(input))
		var der []byte
		der, err = ecdsa.SignASN1(rand.Reader, is.ecKey, sum[:])
		if err == nil {
			var rs struct{ R, S *big.Int }
			if _, err = asn1.Unmarshal(der, &rs); err == nil {
				sig = append(rs.R.FillBytes(make([]byte, 32)), rs.S.FillBytes(make([]byte, 32))...)
			}
		}
	case "EdDSA":
		sig = ed25519.Sign(is.edKey, []byte(input))
	default:
		t.Fatalf("jwtidtest: unknown alg %q", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}
