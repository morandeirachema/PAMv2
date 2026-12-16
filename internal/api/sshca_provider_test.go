package api_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/sshca"
	"github.com/morandeirachema/pamv2/internal/sshca/transittest"
)

// TestTheOperatorsCertificateFromVault is PAMv2's Phase 27 at the API: with
// the authority's key in Vault Transit, the public key the API publishes is
// Vault's, the certificate an operator is signed (POST /api/ca/ssh/sign) is
// signed in Vault, and the revocation list names that authority. Every
// signature the authority makes moves with it: the gateway's is
// TestASessionCertificateFromVault in internal/proxy.
func TestTheOperatorsCertificateFromVault(t *testing.T) {
	f := transittest.Start(t, "ed25519")
	signer, err := sshca.NewTransitSigner(context.Background(), f.Server.URL, f.Token, transittest.Key)
	if err != nil {
		t.Fatal(err)
	}
	ca := sshca.New(signer)
	vaultKey, _ := ssh.NewPublicKey(f.Keys[f.Latest].Public())
	srv, _ := newTestServerOpts(t, nil, api.Options{CA: ca})

	code, body := do(t, srv, http.MethodGet, "/api/ca/ssh", testAPIKey, nil)
	if code != http.StatusOK || !strings.Contains(string(body), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(vaultKey)))[:40]) {
		t.Fatalf("the published authority is not Vault's key: %d %s", code, body)
	}
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "web-op", "host": "10.0.0.9", "port": 22, "os_type": "linux", "protocol": "ssh"})
	tid := int64(jsonMap(t, td)["id"].(float64))
	if c, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "svc", "secret": "pw"}); c != http.StatusCreated {
		t.Fatalf("credential: %d %s", c, d)
	}
	_, opPriv, _ := ed25519.GenerateKey(rand.Reader)
	opSigner, _ := ssh.NewSignerFromKey(opPriv)
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(opSigner.PublicKey())))
	_, chd := do(t, srv, http.MethodPost, "/api/ca/ssh/challenge", testAPIKey, map[string]any{})
	ch, _ := jsonMap(t, chd)["challenge"].(string)
	sig, _ := opSigner.Sign(rand.Reader, []byte(ch))
	code, sd := do(t, srv, http.MethodPost, "/api/ca/ssh/sign", testAPIKey, map[string]any{
		"public_key": pubLine, "challenge": ch, "signature": base64.StdEncoding.EncodeToString(ssh.Marshal(sig)),
		"target": "web-op", "principal": "svc",
	})
	if code != http.StatusOK {
		t.Fatalf("an operator's certificate: %d %s", code, sd)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(jsonMap(t, sd)["certificate"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	cert := parsed.(*ssh.Certificate)
	checker := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(vaultKey.Marshal()) }}
	if err := checker.CheckCert("svc", cert); err != nil {
		t.Fatalf("the operator's certificate under Vault's key: %v", err)
	}
	if code, _ := do(t, srv, http.MethodPost, "/api/ca/ssh/revoke", testAPIKey, map[string]any{"serial": jsonMap(t, sd)["serial"]}); code != http.StatusOK {
		t.Fatalf("revoke: %d", code)
	}
	kc, krl, _, _ := playbackGet(t, srv.URL+"/api/ca/ssh/krl", testAPIKey)
	if kc != http.StatusOK || !strings.Contains(string(krl), string(vaultKey.Marshal())) {
		t.Fatalf("the revocation list does not name Vault's authority: %d", kc)
	}
}
