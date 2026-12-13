package sshexec

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/sshexec/sshtest"
	"golang.org/x/crypto/ssh"
)

// caPEM returns key as an OpenSSH private key and its public half.
func caPEM(t *testing.T, key crypto.PrivateKey) (string, ssh.PublicKey) {
	t.Helper()
	blk, err := ssh.MarshalPrivateKey(key, "test-ca")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(blk)), signer.PublicKey()
}

func newEd25519CA(t *testing.T) (string, ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM(t, priv)
}

// TestCAPublicKey: what can and cannot be an authority, and the public half
// an operator installs on hosts.
func TestCAPublicKey(t *testing.T) {
	edPEM, edPub := newEd25519CA(t)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPEM, ecPub := caPEM(t, ecKey)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaPEM, rsaPub := caPEM(t, rsaKey)
	for name, c := range map[string]struct {
		pem string
		pub ssh.PublicKey
	}{"ed25519": {edPEM, edPub}, "ecdsa": {ecPEM, ecPub}, "rsa": {rsaPEM, rsaPub}} {
		line, fp, err := CAPublicKey(c.pem)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c.pub)))
		if line != want || fp != ssh.FingerprintSHA256(c.pub) || strings.Contains(line, "PRIVATE") {
			t.Fatalf("%s: %q %q", name, line, fp)
		}
	}

	// A 1024-bit key is what the CA refuses; the FIPS build's module will not
	// even make one, so it is made outside enforcement (PAMv2's Phase 22).
	var weak *rsa.PrivateKey
	fips140.WithoutEnforcement(func() { weak, _ = rsa.GenerateKey(rand.Reader, 1024) })
	weakPEM, _ := caPEM(t, weak)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	encBlk, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"not a key":  "correct horse battery staple",
		"public key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(edPub))),
		"garbage":    "-----BEGIN OPENSSH PRIVATE KEY-----\ngarbage\n-----END OPENSSH PRIVATE KEY-----\n",
		"encrypted":  string(pem.EncodeToMemory(encBlk)),
		"rsa 1024":   weakPEM,
	} {
		if _, _, err := CAPublicKey(bad); err == nil {
			t.Fatalf("%s accepted as an authority", name)
		} else if strings.Contains(err.Error(), "PRIVATE KEY-----\n") || strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("%s: key material in the error: %v", name, err)
		}
	}
}

// TestExecCert: a host that trusts only the authority runs the command for a
// certificate signed per call, and refuses every certificate it should.
func TestExecCert(t *testing.T) {
	caKey, caPub := newEd25519CA(t)
	srv := sshtest.StartCA(t, "deploy", caPub)
	c := Config{Timeout: 5 * time.Second, CertTTL: 3 * time.Minute}
	ctx := context.Background()

	uc, err := c.IssueUserCert(caKey, "deploy", "pamvmcp:bot:c-1")
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.ExecCert(ctx, srv.Host, srv.Port, uc, "uptime")
	if err != nil || res.Output != "ran: uptime\n" {
		t.Fatalf("%+v %v", res, err)
	}
	certs := srv.Certs()
	if len(certs) != 1 {
		t.Fatalf("host accepted %d certificates", len(certs))
	}
	seen := certs[0]
	valid := time.Unix(int64(seen.ValidBefore), 0).Sub(time.Unix(int64(seen.ValidAfter), 0)) // #nosec G115 -- test
	if seen.KeyId != "pamvmcp:bot:c-1" || strings.Join(seen.ValidPrincipals, ",") != "deploy" || seen.CertType != ssh.UserCert ||
		seen.Serial != uc.Info.Serial || seen.Serial == 0 || valid > 3*time.Minute+certSkew || len(seen.Extensions) != 0 || len(seen.CriticalOptions) != 0 {
		t.Fatalf("certificate: %+v (valid %s)", seen, valid)
	}
	if uc.Info.CAFingerprint != ssh.FingerprintSHA256(caPub) || time.Until(uc.Info.ValidBefore) > 3*time.Minute {
		t.Fatalf("info: %+v", uc.Info)
	}
	// Every call is its own key pair and serial.
	uc2, _ := c.IssueUserCert(caKey, "deploy", "pamvmcp:bot:c-2")
	if _, err := c.ExecCert(ctx, srv.Host, srv.Port, uc2, "id"); err != nil {
		t.Fatal(err)
	}
	if two := srv.Certs(); len(two) != 2 || string(two[0].Key.Marshal()) == string(two[1].Key.Marshal()) || two[0].Serial == two[1].Serial {
		t.Fatal("a certificate key or serial was reused")
	}
	// Wipe zeroes the ephemeral private key.
	uc2.Wipe()
	for _, b := range uc2.priv {
		if b != 0 {
			t.Fatal("ephemeral key not wiped")
		}
	}
	if _, err := c.ExecCert(ctx, srv.Host, srv.Port, uc2, "id"); err == nil {
		t.Fatal("a wiped certificate authenticated")
	}

	refused := func(name string, cfg Config, uc *UserCert, why string) {
		t.Helper()
		before := srv.FailedAuths()
		if _, err := cfg.ExecCert(ctx, srv.Host, srv.Port, uc, "uptime"); err == nil || !strings.Contains(err.Error(), "auth failed") {
			t.Fatalf("%s: accepted (%v)", name, err)
		}
		if srv.FailedAuths() == before {
			t.Fatalf("%s: the host did not refuse it", name)
		}
		if r := srv.Refusals(); !strings.Contains(r[len(r)-1], why) {
			t.Fatalf("%s: refused for %q", name, r[len(r)-1])
		}
	}
	// A certificate for another principal, presented as deploy.
	other, _ := c.IssueUserCert(caKey, "root", "pamvmcp:bot:c-3")
	other.Info.Principal = "deploy"
	refused("another principal", c, other, "principal")
	// An expired certificate: signed by a clock an hour behind.
	past := c
	past.Now = func() time.Time { return time.Now().Add(-time.Hour) }
	old, _ := past.IssueUserCert(caKey, "deploy", "pamvmcp:bot:c-4")
	refused("expired", c, old, "expired")
	// A certificate from an authority the host does not trust.
	strangerKey, _ := newEd25519CA(t)
	stranger, _ := c.IssueUserCert(strangerKey, "deploy", "pamvmcp:bot:c-5")
	refused("another authority", c, stranger, "unrecognized authority")
	// source-address: outside the list is refused, inside admitted.
	far := c
	far.CertSourceAddress = "10.0.0.0/8"
	away, _ := far.IssueUserCert(caKey, "deploy", "pamvmcp:bot:c-6")
	refused("source-address", far, away, "source-address")
	near := c
	near.CertSourceAddress = "127.0.0.1/32,::1"
	home, _ := near.IssueUserCert(caKey, "deploy", "pamvmcp:bot:c-7")
	if _, err := near.ExecCert(ctx, srv.Host, srv.Port, home, "id"); err != nil {
		t.Fatalf("source-address admitting loopback: %v", err)
	}
	if last := srv.Certs()[len(srv.Certs())-1]; last.CriticalOptions["source-address"] != "127.0.0.1/32,::1" {
		t.Fatalf("source-address not in the certificate: %v", last.CriticalOptions)
	}
	// No principal, no certificate; an unusable authority, no certificate.
	if _, err := c.IssueUserCert(caKey, "", "k"); err == nil {
		t.Fatal("empty principal signed")
	}
	if _, err := c.IssueUserCert("not a key", "deploy", "k"); err == nil {
		t.Fatal("garbage authority signed")
	}
	if _, err := c.ExecCert(ctx, srv.Host, srv.Port, nil, "id"); err == nil {
		t.Fatal("nil certificate ran")
	}
	// The host never ran anything for a refused certificate.
	if got := strings.Join(srv.Commands(), "|"); got != "uptime|id|id" {
		t.Fatalf("host ran %s", got)
	}
}

// TestRSAAndECDSAAuthorities: the other two key types sign certificates a
// host accepts.
func TestRSAAndECDSAAuthorities(t *testing.T) {
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	c := Config{Timeout: 5 * time.Second}
	for name, key := range map[string]crypto.PrivateKey{"ecdsa": ecKey, "rsa": rsaKey} {
		pemText, pub := caPEM(t, key)
		srv := sshtest.StartCA(t, "deploy", pub)
		uc, err := c.IssueUserCert(pemText, "deploy", "pamvmcp:bot:"+name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := c.ExecCert(context.Background(), srv.Host, srv.Port, uc, "uptime"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := srv.Certs(); len(got) != 1 || got[0].SignatureKey.Type() != pub.Type() {
			t.Fatalf("%s: %v", name, got)
		}
		if got := time.Until(uc.Info.ValidBefore); got > DefaultCertTTL || got < DefaultCertTTL-time.Minute {
			t.Fatalf("%s: default TTL not applied: %s", name, got)
		}
	}
}
