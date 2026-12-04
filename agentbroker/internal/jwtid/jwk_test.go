package jwtid_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
)

// TestThumbprintAndPublicJWK (Phase 65): a key's thumbprint is the hash of
// its required members alone, in their fixed order, whatever else the JWK
// says and however it is spelled; a JWK is read as a public key only when it
// is one PAMvMCP verifies with and carries nothing private.
func TestThumbprintAndPublicJWK(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(is.JWKS(), &set); err != nil {
		t.Fatal(err)
	}
	canon := map[string]func(k map[string]any) string{
		"RSA": func(k map[string]any) string {
			return `{"e":"` + k["e"].(string) + `","kty":"RSA","n":"` + k["n"].(string) + `"}`
		},
		"EC": func(k map[string]any) string {
			return `{"crv":"P-256","kty":"EC","x":"` + k["x"].(string) + `","y":"` + k["y"].(string) + `"}`
		},
		"OKP": func(k map[string]any) string { return `{"crv":"Ed25519","kty":"OKP","x":"` + k["x"].(string) + `"}` },
	}
	seen := map[string]bool{}
	for _, k := range set.Keys {
		if k["use"] != "sig" {
			continue
		}
		raw, _ := json.Marshal(k)
		got, err := jwtid.Thumbprint(raw)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(canon[k["kty"].(string)](k)))
		if want := base64.RawURLEncoding.EncodeToString(sum[:]); got != want || !jwtid.ValidThumbprint(got) {
			t.Fatalf("%s key: thumbprint %s, want %s", k["kty"], got, want)
		}
		seen[got] = true
		// The same key spelled with other members is the same key.
		delete(k, "kid")
		delete(k, "alg")
		k["use"] = "anything"
		k["x5c"] = []string{"ignored"}
		again, _ := json.Marshal(k)
		if other, err := jwtid.Thumbprint(again); err != nil || other != got {
			t.Fatalf("%s key, spelled otherwise: %s %v", k["kty"], other, err)
		}
		if _, err := jwtid.PublicJWK(raw); err != nil {
			t.Fatalf("%s key as a public JWK: %v", k["kty"], err)
		}
		k["d"] = "c2VjcmV0"
		private, _ := json.Marshal(k)
		if _, err := jwtid.PublicJWK(private); !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), "private") {
			t.Fatalf("%s key with a private member: %v", k["kty"], err)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("%d distinct thumbprints for three keys", len(seen))
	}
	for name, raw := range map[string]string{
		"a symmetric key":   `{"kty":"oct","k":"c2VjcmV0"}`,
		"another curve":     `{"kty":"EC","crv":"P-384","x":"AA","y":"AA"}`,
		"a short RSA key":   `{"kty":"RSA","n":"AQAB","e":"AQAB"}`,
		"not a JWK":         `"key"`,
		"an unknown family": `{"kty":"PQ","x":"AA"}`,
	} {
		if _, err := jwtid.PublicJWK([]byte(raw)); !errors.Is(err, jwtid.ErrInvalid) {
			t.Errorf("%s read as a public key: %v", name, err)
		}
	}
	for _, raw := range []string{`{"kty":"EC","crv":"P-256","x":"AA"}`, `{"kty":"RSA","e":"AQAB"}`, `{"kty":"oct","k":"x"}`, `[]`} {
		if got, err := jwtid.Thumbprint([]byte(raw)); err == nil {
			t.Errorf("a thumbprint %s of %s", got, raw)
		}
	}
	for s, ok := range map[string]bool{strings.Repeat("A", 43): true, strings.Repeat("A", 42): false, strings.Repeat("A", 44): false, strings.Repeat("+", 43): false, "": false} {
		if jwtid.ValidThumbprint(s) != ok {
			t.Errorf("ValidThumbprint(%q) = %v", s, !ok)
		}
	}
}

// TestTokenConfirmation (Phase 65): a token says which key it is bound to in
// cnf.jkt; one that says nothing is a bearer token; one bound by anything
// else, or by a jkt that is no thumbprint, is refused, since it is not a
// bearer token and PAMvMCP cannot check what it is bound to.
func TestTokenConfirmation(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	v, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	jkt := strings.Repeat("k", 43)
	verify := func(cnf any) (jwtid.Claims, error) {
		c := jwtidtest.Claims{Sub: "agent-1"}
		if cnf != "absent" {
			c.Extra = map[string]any{"cnf": cnf}
		}
		return v.Verify(ctx, is.Token(t, "ES256", c))
	}
	if c, err := verify("absent"); err != nil || c.JKT != "" {
		t.Fatalf("a bearer token: %+v %v", c, err)
	}
	if c, err := verify(nil); err != nil || c.JKT != "" {
		t.Fatalf("a null cnf: %+v %v", c, err)
	}
	if c, err := verify(map[string]any{"jkt": jkt}); err != nil || c.JKT != jkt {
		t.Fatalf("a token bound to a key: %+v %v", c, err)
	}
	if c, err := verify(map[string]any{"jkt": jkt, "x5t#S256": "also"}); err != nil || c.JKT != jkt {
		t.Fatalf("a token bound two ways: %+v %v", c, err)
	}
	for name, cnf := range map[string]any{
		"a certificate":       map[string]any{"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"},
		"an empty cnf":        map[string]any{},
		"a jkt of no shape":   map[string]any{"jkt": "short"},
		"a jkt not a string":  map[string]any{"jkt": 7},
		"a cnf not an object": "jkt",
	} {
		if _, err := verify(cnf); !errors.Is(err, jwtid.ErrInvalid) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
}
