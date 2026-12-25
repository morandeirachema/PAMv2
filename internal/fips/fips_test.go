package fips_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/fips"
)

func serverCert(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pam"}, DNSNames: []string{"pam"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// handshake runs one TLS handshake between a server under the profile and a
// client configured by client, and returns what was agreed.
func handshake(t *testing.T, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	sc, cc := net.Pipe()
	defer sc.Close()
	defer cc.Close()
	srv := tls.Server(sc, fips.TLS(&tls.Config{Certificates: []tls.Certificate{serverCert(t)}}))
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	client.InsecureSkipVerify = true // #nosec G402 -- a test of the negotiation, not of trust
	c := tls.Client(cc, client)
	err := c.Handshake()
	if err != nil {
		cc.Close()
		<-errc
		return tls.ConnectionState{}, err
	}
	if serr := <-errc; serr != nil {
		return tls.ConnectionState{}, serr
	}
	return c.ConnectionState(), nil
}

// TestTheTLSProfile (PAMv2's Phase 22): a PAMv2 listener refuses TLS 1.1
// and a TLS 1.2 client that offers only CBC or RSA key transport; agrees
// ECDHE with AES-GCM in TLS 1.2; and, with a client that supports it, the
// hybrid post-quantum ML-KEM-1024 with P-384, which it prefers.
func TestTheTLSProfile(t *testing.T) {
	if _, err := handshake(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}); err == nil {
		t.Fatal("TLS 1.1 was agreed")
	}
	for name, suite := range map[string]uint16{
		"CBC":               tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		"RSA key transport": tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	} {
		if _, err := handshake(t, &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{suite}}); err == nil {
			t.Fatalf("a TLS 1.2 client offering only %s was served", name)
		}
	}
	st, err := handshake(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	name := tls.CipherSuiteName(st.CipherSuite)
	if err != nil || st.Version != tls.VersionTLS12 || !strings.HasPrefix(name, "TLS_ECDHE_") || !(strings.Contains(name, "_GCM_") || strings.Contains(name, "CHACHA20")) {
		t.Fatalf("TLS 1.2: %x %s %v", st.Version, name, err)
	}
	// A client that asks for AES-256-GCM alone (CNSA) is served it.
	st, err = handshake(t, &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}})
	if err != nil || st.CipherSuite != tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 {
		t.Fatalf("TLS 1.2, AES-256-GCM: %s %v", tls.CipherSuiteName(st.CipherSuite), err)
	}
	st, err = handshake(t, &tls.Config{CurvePreferences: fips.Groups()})
	if err != nil || st.Version != tls.VersionTLS13 || !hybrid(st.CurveID) {
		t.Fatalf("TLS 1.3: %x %v %v, want a hybrid post-quantum group", st.Version, st.CurveID, err)
	}
	st, err = handshake(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}})
	if err != nil || st.CurveID != tls.SecP384r1MLKEM1024 {
		t.Fatalf("TLS 1.3 with ML-KEM-1024 and P-384 alone: %v %v", st.CurveID, err)
	}
}

func hybrid(c tls.CurveID) bool {
	switch c {
	case tls.SecP384r1MLKEM1024, tls.SecP256r1MLKEM768, tls.X25519MLKEM768:
		return true
	}
	return false
}

// TestTheSSHServerOffersNoSHA1 (finding FY): the gateway's lists carry none in
// either build, and in the standard build they are otherwise the library's, in
// its order, the hybrid post-quantum key exchange first.
func TestTheSSHServerOffersNoSHA1(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var c ssh.ServerConfig
	if err := fips.SSHServer(&c, signer); err != nil {
		t.Fatal(err)
	}
	if len(c.KeyExchanges) == 0 || len(c.MACs) == 0 {
		t.Fatalf("the library's defaults are left to it: %+v", c.Config)
	}
	for _, a := range slices.Concat(c.KeyExchanges, c.Ciphers, c.MACs) {
		if strings.Contains(a, "sha1") {
			t.Errorf("%s is offered", a)
		}
	}
	if fips140.Enabled() {
		return
	}
	if c.KeyExchanges[0] != ssh.KeyExchangeMLKEM768X25519 {
		t.Errorf("the first key exchange is %s, not the hybrid", c.KeyExchanges[0])
	}
	var d ssh.Config
	d.SetDefaults()
	for _, l := range []struct{ got, library []string }{{c.KeyExchanges, d.KeyExchanges}, {c.MACs, d.MACs}} {
		var want []string
		for _, a := range l.library {
			if a != ssh.InsecureKeyExchangeDH14SHA1 && a != ssh.HMACSHA1 && a != ssh.InsecureHMACSHA196 {
				want = append(want, a)
			}
		}
		if !slices.Equal(l.got, want) {
			t.Errorf("offered %v, want %v", l.got, want)
		}
	}
}

// TestSSHInTheFIPSBuild (PAMv2's Phase 22): in FIPS mode an SSH
// configuration is narrowed to the module's approved algorithms in the CNSA
// order (RFC 9212); outside it, nothing changes.
func TestSSHInTheFIPSBuild(t *testing.T) {
	var c ssh.Config
	fips.SSH(&c)
	if !fips140.Enabled() {
		if c.KeyExchanges != nil || c.Ciphers != nil || c.MACs != nil {
			t.Fatalf("the standard build's SSH was changed: %+v", c)
		}
		if fips.Build() != "standard" {
			t.Fatalf("build: %s", fips.Build())
		}
		return
	}
	if c.KeyExchanges[0] != ssh.KeyExchangeECDHP384 || c.Ciphers[0] != ssh.CipherAES256CTR || c.MACs[0] != ssh.HMACSHA512ETM {
		t.Fatalf("not in CNSA order: %+v", c)
	}
}
