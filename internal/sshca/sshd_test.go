package sshca_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/sshca"
	"github.com/morandeirachema/pamv2/internal/sshca/sshdtest"
)

// TestARealOpenSSHAcceptsTheCertificate is the control of PAMv2's Phase 27:
// a certificate this package signs with a key in the process is accepted by
// a real OpenSSH server that trusts its authority, and one signed by another
// authority is not. The providers' own tests use the same server.
func TestARealOpenSSHAcceptsTheCertificate(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ca := sshca.New(signer)
	srv := sshdtest.Start(t, ca.PublicKey())
	certSigner, _, err := ca.IssueUser(srv.User, time.Minute, "pamv2-test")
	if err != nil {
		t.Fatal(err)
	}
	out, err := srv.Login(certSigner, "echo signed-by-pamv2")
	if err != nil || out != "signed-by-pamv2" {
		t.Fatalf("a real sshd and a certificate of its authority: %q %v\n%s", out, err, srv.Log())
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(other)
	stranger, _, _ := sshca.New(otherSigner).IssueUser(srv.User, time.Minute, "pamv2-test")
	if _, err := srv.Login(stranger, "true"); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
		t.Fatalf("a certificate of another authority: %v", err)
	}
}
