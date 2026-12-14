// Package clientcerttest mints a client CA, its leaves and its CRLs for tests
// of PAMv2's Phase 19.
package clientcerttest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

var serial atomic.Int64

// CA is a client certificate authority.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
	// File is the CA's PEM, written in the test's temporary directory.
	File string
	dir  string
	crl  int64
}

func key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// NewCA mints a CA named name.
func NewCA(t testing.TB, name string) *CA {
	t.Helper()
	k := key(t)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial.Add(1) + 1000), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	dir := t.TempDir()
	file := filepath.Join(dir, "client-ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &CA{Cert: c, Key: k, File: file, dir: dir}
}

// Leaf is a client certificate and its key.
type Leaf struct {
	Cert *x509.Certificate
	TLS  tls.Certificate
}

// Leaf mints a client certificate for cn (and email, when set) valid until
// notAfter.
func (ca *CA) Leaf(t testing.TB, cn, email string, notAfter time.Time) Leaf {
	t.Helper()
	k := key(t)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial.Add(1) + 5000), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if email != "" {
		tpl.EmailAddresses = []string{email}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &k.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return Leaf{Cert: c, TLS: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: c}}
}

// Header is the leaf as a proxy forwards it: URL-escaped PEM.
func (l Leaf) Header() string {
	return url.QueryEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.Cert.Raw})))
}

// WriteCRL writes, at the CA's CRL path, a CRL revoking leaves, and returns
// the path. Each call is a new CRL number, and a later modification time.
func (ca *CA) WriteCRL(t testing.TB, leaves ...Leaf) string {
	t.Helper()
	ca.crl++
	var entries []x509.RevocationListEntry
	for _, l := range leaves {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: l.Cert.SerialNumber, RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(ca.crl), ThisUpdate: time.Now().Add(-time.Minute),
		NextUpdate: time.Now().Add(time.Hour), RevokedCertificateEntries: entries}, ca.Cert, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(ca.dir, "client.crl")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	// A later modification time than the last write, whatever the
	// filesystem's clock resolution.
	at := time.Now().Add(time.Duration(ca.crl) * time.Second)
	if err := os.Chtimes(path, at, at); err != nil {
		t.Fatal(err)
	}
	return path
}

// ServerFiles mints a server certificate for 127.0.0.1 and localhost signed by
// the CA, writes it and its key in the CA's directory, and returns their paths.
func (ca *CA) ServerFiles(t testing.TB) (certFile, keyFile string) {
	t.Helper()
	k := key(t)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial.Add(1) + 9000), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &k.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(ca.dir, "server.pem"), filepath.Join(ca.dir, "server-key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}
