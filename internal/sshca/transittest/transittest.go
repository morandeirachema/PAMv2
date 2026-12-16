// Package transittest is Vault's Transit engine for one signing key, in
// process (PAMv2's Phase 27): it answers in Vault's shapes and signs with real
// keys it holds, so a test of the SSH authority's vault-transit provider
// proves the signatures and not only the requests. A real Vault is
// sshca.TestTheCAKeyInARealVault's, in CI.
package transittest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Fake is Vault's Transit engine for one key, answering in Vault's
// shapes and signing with a real key it holds: two versions, of which it can
// be told to sign with the wrong one.
type Fake struct {
	// Server is the fake's address.
	Server *httptest.Server
	Kind   string
	// Keys are the versions of the key, by number; Latest is the newest.
	Keys   map[int]crypto.Signer
	Latest int
	// Lie makes it sign with version 1 whatever it is asked.
	Lie bool
	// Exportable reports the key as exportable, which the signer refuses.
	Exportable bool
	Token      string
	mu         sync.Mutex
}

// Key is the one key name the fake knows.
const Key = "pam-ssh-ca"

// Start runs the fake for a key of kind (ed25519, ecdsa-p256, or anything else
// to be refused) with two versions, until the test ends.
func Start(t *testing.T, kind string) *Fake {
	t.Helper()
	f := &Fake{Kind: kind, Keys: map[int]crypto.Signer{}, Latest: 2, Token: "s.vault-token"}
	for v := 1; v <= 2; v++ {
		if kind == "ed25519" {
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			f.Keys[v] = k
		} else {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			f.Keys[v] = k
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("X-Vault-Token") != f.Token {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/"+Key:
			keys := map[string]any{}
			for v, k := range f.Keys {
				pub := ""
				if f.Kind == "ed25519" {
					pub = base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
				} else {
					der, _ := x509.MarshalPKIXPublicKey(k.Public())
					pub = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
				}
				keys[fmt.Sprint(v)] = map[string]any{"public_key": pub}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": f.Kind, "latest_version": f.Latest, "exportable": f.Exportable, "allow_plaintext_backup": false, "imported_key": false, "keys": keys}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/transit/sign/"+Key:
			var in struct {
				Input   string `json:"input"`
				Version int    `json:"key_version"`
				Hash    string `json:"hash_algorithm"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			data, _ := base64.StdEncoding.DecodeString(in.Input)
			v := in.Version
			if f.Lie {
				v = 1
			}
			var sig []byte
			if f.Kind == "ed25519" {
				sig = ed25519.Sign(f.Keys[v].(ed25519.PrivateKey), data)
			} else {
				if in.Hash != "sha2-256" {
					http.Error(w, `{"errors":["hash"]}`, http.StatusBadRequest)
					return
				}
				d := sha256.Sum256(data)
				sig, _ = ecdsa.SignASN1(rand.Reader, f.Keys[v].(*ecdsa.PrivateKey), d[:])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"signature": fmt.Sprintf("vault:v%d:%s", in.Version, base64.StdEncoding.EncodeToString(sig))}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	f.Server = srv
	return f
}
