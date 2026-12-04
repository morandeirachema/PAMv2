package clientkey_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/clientkey"
)

// TestKeyAndAssertion: a key round-trips through its text, its thumbprint is
// stable, its JWK carries no private part, and an assertion verifies under
// the JWK with the claims RFC 10070 has a client assertion carry.
func TestKeyAndAssertion(t *testing.T) {
	text, err := clientkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	k, err := clientkey.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := clientkey.Parse(text)
	if k.ID == "" || k.ID != again.ID {
		t.Fatalf("thumbprints %q and %q", k.ID, again.ID)
	}
	other, _ := clientkey.Generate()
	if o, _ := clientkey.Parse(other); o.ID == k.ID {
		t.Fatal("two keys, one thumbprint")
	}
	jwk := k.JWK()
	raw, _ := json.Marshal(jwk)
	if _, ok := jwk["d"]; ok || strings.Contains(string(raw), `"d"`) || jwk["kid"] != k.ID || jwk["alg"] != "ES256" {
		t.Fatalf("the JWK: %s", raw)
	}
	// The thumbprint is RFC 7638's over the JWK's required members.
	sum := sha256.Sum256([]byte(`{"crv":"P-256","kty":"EC","x":"` + jwk["x"].(string) + `","y":"` + jwk["y"].(string) + `"}`))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != k.ID {
		t.Fatal("the kid is not the RFC 7638 thumbprint")
	}
	now := time.Now()
	a, err := k.Assertion("https://pam.example/oauth/client.json", "https://as.example", now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(a, ".")
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	cb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	var header, claims map[string]any
	_ = json.Unmarshal(hb, &header)
	_ = json.Unmarshal(cb, &claims)
	if header["alg"] != "ES256" || header["kid"] != k.ID || header["typ"] != "client-authentication+jwt" {
		t.Fatalf("header %v", header)
	}
	if claims["iss"] != "https://pam.example/oauth/client.json" || claims["sub"] != claims["iss"] || claims["aud"] != "https://as.example" ||
		claims["exp"].(float64)-claims["iat"].(float64) != 60 || claims["jti"] == "" {
		t.Fatalf("claims %v", claims)
	}
	x, _ := base64.RawURLEncoding.DecodeString(jwk["x"].(string))
	y, _ := base64.RawURLEncoding.DecodeString(jwk["y"].(string))
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		t.Fatal(err)
	}
	der, _ := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.VerifyASN1(pub, digest[:], der) {
		t.Fatal("the assertion does not verify under its JWK")
	}
	b, _ := k.Assertion("https://pam.example/oauth/client.json", "https://as.example", now)
	var cb2 map[string]any
	p2, _ := base64.RawURLEncoding.DecodeString(strings.Split(b, ".")[1])
	_ = json.Unmarshal(p2, &cb2)
	if cb2["jti"] == claims["jti"] {
		t.Fatal("two assertions, one jti")
	}
	for _, bad := range []string{"", "not base64!", base64.StdEncoding.EncodeToString([]byte("not a key"))} {
		if _, err := clientkey.Parse(bad); err == nil {
			t.Fatalf("parsed %q", bad)
		}
	}
	if _, err := k.Assertion("", "https://as.example", now); err == nil {
		t.Fatal("an assertion with no client")
	}
	doc := clientkey.Document("https://pam.example/", "https://pam.example/api/oauth/callback")
	if doc["client_id"] != "https://pam.example/oauth/client.json" || doc["jwks_uri"] != "https://pam.example/oauth/jwks.json" || doc["token_endpoint_auth_method"] != "private_key_jwt" {
		t.Fatalf("the document: %v", doc)
	}
}
