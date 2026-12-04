// Package dpoptest is a client's side of DPoP for tests: a private key that
// never leaves it, the JWK and thumbprint an agent is bound with, and proofs
// made for a request, each of which a test can bend to prove what the
// verifier holds a proof to.
package dpoptest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/dpop"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
)

// Key is a client's proof key: P-256 (ES256) or Ed25519 (EdDSA).
type Key struct {
	alg string
	ec  *ecdsa.PrivateKey
	ed  ed25519.PrivateKey
}

// New makes an ES256 key.
func New(t *testing.T) *Key {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Key{alg: "ES256", ec: k}
}

// NewEd makes an EdDSA key.
func NewEd(t *testing.T) *Key {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Key{alg: "EdDSA", ed: k}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// JWK is the public key as a client publishes it.
func (k *Key) JWK() map[string]any {
	if k.ed != nil {
		return map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64(k.ed.Public().(ed25519.PublicKey))}
	}
	pt, err := k.ec.PublicKey.Bytes()
	if err != nil {
		panic("dpoptest: " + err.Error())
	}
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64(pt[1:33]), "y": b64(pt[33:65])}
}

// Thumbprint is the key's RFC 7638 thumbprint: what an agent is bound with,
// and what a token's cnf.jkt names.
func (k *Key) Thumbprint() string {
	raw, _ := json.Marshal(k.JWK())
	jkt, err := jwtid.Thumbprint(raw)
	if err != nil {
		panic("dpoptest: " + err.Error())
	}
	return jkt
}

// Options bend a proof. The zero value is a proof made now, with a fresh jti,
// typed dpop+jwt, for the credential given.
type Options struct {
	At     time.Time      // iat (zero: now)
	JTI    string         // (empty: random)
	Typ    string         // (empty: dpop+jwt)
	NoATH  bool           // leave ath out
	Header map[string]any // merged into the header; nil removes a member
	Claims map[string]any // merged into the claims; nil removes a member
	// SignWith signs the proof with another key while the header still names
	// this one: a proof forged for a public key somebody knows.
	SignWith *Key
}

// Proof makes a proof for one request with the credential it accompanies.
func (k *Key) Proof(method, url, credential string, o Options) string {
	if o.At.IsZero() {
		o.At = time.Now()
	}
	if o.JTI == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		o.JTI = hex.EncodeToString(b)
	}
	if o.Typ == "" {
		o.Typ = dpop.Type
	}
	header := map[string]any{"typ": o.Typ, "alg": k.alg, "jwk": k.JWK()}
	claims := map[string]any{"jti": o.JTI, "htm": method, "htu": url, "iat": o.At.Unix(), "ath": dpop.Hash(credential)}
	if o.NoATH {
		delete(claims, "ath")
	}
	merge := func(into, from map[string]any) {
		for name, v := range from {
			if v == nil {
				delete(into, name)
				continue
			}
			into[name] = v
		}
	}
	merge(header, o.Header)
	merge(claims, o.Claims)
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(c)
	signer := k
	if o.SignWith != nil {
		signer = o.SignWith
	}
	return input + "." + b64(signer.sign([]byte(input)))
}

func (k *Key) sign(input []byte) []byte {
	if k.ed != nil {
		return ed25519.Sign(k.ed, input)
	}
	sum := sha256.Sum256(input)
	der, err := ecdsa.SignASN1(rand.Reader, k.ec, sum[:])
	if err != nil {
		panic("dpoptest: " + err.Error())
	}
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &rs); err != nil {
		panic("dpoptest: " + err.Error())
	}
	return append(rs.R.FillBytes(make([]byte, 32)), rs.S.FillBytes(make([]byte, 32))...)
}
