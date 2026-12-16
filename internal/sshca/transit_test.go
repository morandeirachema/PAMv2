package sshca_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/sshca"
	"github.com/morandeirachema/pamv2/internal/sshca/sshdtest"
	"github.com/morandeirachema/pamv2/internal/sshca/transittest"
)

// TestTheCAKeyInVaultTransit is PAMv2's Phase 27 for vault-transit: for an
// ed25519 key and an ecdsa-p256 one, the authority's public key is the pinned
// version's, a certificate it signs verifies under it and is accepted by a
// real OpenSSH server (with PAM_TEST_SSHD), and a signature Vault made with
// another version is refused before anything uses it.
func TestTheCAKeyInVaultTransit(t *testing.T) {
	for _, kind := range []string{"ed25519", "ecdsa-p256"} {
		t.Run(kind, func(t *testing.T) {
			f := transittest.Start(t, kind)
			srv := f.Server
			ctx := context.Background()
			signer, err := sshca.NewTransitSigner(ctx, srv.URL, f.Token, transittest.Key)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := ssh.NewPublicKey(f.Keys[2].Public())
			if signer.Version() != 2 || string(signer.PublicKey().Marshal()) != string(want.Marshal()) {
				t.Fatalf("pinned version %d, key %s", signer.Version(), ssh.FingerprintSHA256(signer.PublicKey()))
			}
			ca := sshca.New(signer)
			_, cert, err := ca.IssueUser("deploy", time.Minute, "dana@db-01")
			if err != nil {
				t.Fatal(err)
			}
			checker := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(want.Marshal()) }}
			if err := checker.CheckCert("deploy", cert); err != nil {
				t.Fatalf("the certificate under the pinned key: %v", err)
			}
			// A real OpenSSH server.
			if os.Getenv("PAM_TEST_SSHD") != "" {
				sshd := sshdtest.Start(t, ca.PublicKey())
				cs, _, err := ca.IssueUser(sshd.User, time.Minute, "pamv2-transit")
				if err != nil {
					t.Fatal(err)
				}
				if out, err := sshd.Login(cs, "echo transit"); err != nil || out != "transit" {
					t.Fatalf("a real sshd: %q %v\n%s", out, err, sshd.Log())
				}
			}
			// Vault answers with another version: refused, nothing signed.
			f.Lie = true
			if _, _, err := ca.IssueUser("deploy", time.Minute, "x"); err == nil || !strings.Contains(err.Error(), "does not verify under the pinned key") {
				t.Fatalf("a signature of another version: %v", err)
			}
			f.Lie = false
			// The key rotated in Vault: the signer still signs with what the
			// targets trust.
			f.Latest = 3
			f.Keys[3] = f.Keys[1]
			if _, _, err := ca.IssueUser("deploy", time.Minute, "x"); err != nil {
				t.Fatalf("after the key rotated in Vault: %v", err)
			}
		})
	}
	// What is refused at the start.
	f := transittest.Start(t, "rsa-2048")
	srv := f.Server
	for name, args := range map[string][3]string{
		"a key of another type": {srv.URL, f.Token, transittest.Key},
		"a wrong token":         {srv.URL, "s.wrong", transittest.Key},
		"no such key":           {srv.URL, f.Token, "absent"},
		"plaintext off-host":    {"http://vault.corp.example:8200", f.Token, transittest.Key},
		"no token":              {srv.URL, "", transittest.Key},
	} {
		if _, err := sshca.NewTransitSigner(context.Background(), args[0], args[1], args[2]); err == nil {
			t.Fatalf("%s: a signer was made", name)
		}
	}
}

// TestTheCAKeyInARealVault runs the same against a real Vault server
// (PAM_TEST_VAULT_ADDR and PAM_TEST_VAULT_TOKEN, a dev server in CI's
// real-software job), whose Transit engine holds an ecdsa-p256 key the test
// makes and an ed25519 one, and a real OpenSSH server (PAM_TEST_SSHD).
func TestTheCAKeyInARealVault(t *testing.T) {
	addr, token := os.Getenv("PAM_TEST_VAULT_ADDR"), os.Getenv("PAM_TEST_VAULT_TOKEN")
	if addr == "" || token == "" {
		t.Skip("PAM_TEST_VAULT_ADDR and PAM_TEST_VAULT_TOKEN not set")
	}
	vault := func(method, path string, body any) {
		t.Helper()
		var rd *strings.Reader
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
		req, _ := http.NewRequest(method, addr+path, rd)
		req.Header.Set("X-Vault-Token", token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 && !(path == "/v1/sys/mounts/transit" && resp.StatusCode == 400) {
			t.Fatalf("Vault %s %s: %s", method, path, resp.Status)
		}
	}
	vault(http.MethodPost, "/v1/sys/mounts/transit", map[string]any{"type": "transit"})
	for _, kind := range []string{"ecdsa-p256", "ed25519"} {
		name := fmt.Sprintf("pam-ssh-ca-%s-%d", kind, time.Now().UnixNano())
		vault(http.MethodPost, "/v1/transit/keys/"+name, map[string]any{"type": kind})
		signer, err := sshca.NewTransitSigner(context.Background(), addr, token, name)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		ca := sshca.New(signer)
		sshd := sshdtest.Start(t, ca.PublicKey())
		cs, _, err := ca.IssueUser(sshd.User, time.Minute, "pamv2-real-vault")
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if out, err := sshd.Login(cs, "echo real-vault"); err != nil || out != "real-vault" {
			t.Fatalf("%s: a real sshd: %q %v\n%s", kind, out, err, sshd.Log())
		}
		// The operator's certificate and the revocation list name the same
		// authority.
		if krl := ca.KRL([]uint64{1}, 1, time.Now()); !strings.Contains(string(krl), string(signer.PublicKey().Marshal())) {
			t.Fatalf("%s: the revocation list does not name the authority", kind)
		}
	}
}

// TestAKeyThatCanLeaveVaultIsRefused (the review of 2026-12-16): an
// exportable Transit key is not one that never leaves Vault.
func TestAKeyThatCanLeaveVaultIsRefused(t *testing.T) {
	f := transittest.Start(t, "ed25519")
	f.Exportable = true
	if _, err := sshca.NewTransitSigner(context.Background(), f.Server.URL, f.Token, transittest.Key); err == nil || !strings.Contains(err.Error(), "exportable") {
		t.Fatalf("an exportable key: %v", err)
	}
}

// flaky fails its first n signatures, as an HSM or a Vault that did not
// answer, then signs.
type flaky struct {
	ssh.Signer
	n int
}

func (f *flaky) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	if f.n > 0 {
		f.n--
		return nil, errors.New("not now")
	}
	return f.Signer.Sign(r, data)
}

// TestABlipDoesNotFixTheChallengeKey (the review of 2026-12-16): a signer
// that fails once does not fix a random challenge key for the life of the
// process; once it signs, two authorities over the same key accept each
// other's challenges, as two replicas must.
func TestABlipDoesNotFixTheChallengeKey(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	base, _ := ssh.NewSignerFromKey(priv)
	a := sshca.New(&flaky{Signer: base, n: 1})
	b := sshca.New(base)
	_ = a.MintChallenge(time.Minute) // during the blip
	if ch := a.MintChallenge(time.Minute); !b.VerifyChallenge(ch) {
		t.Fatal("after the blip, a challenge of one replica does not verify on the other")
	}
}
