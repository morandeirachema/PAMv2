package clientcert_test

import (
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/clientcert"
	"github.com/morandeirachema/pamv2/internal/clientcert/clientcerttest"
)

// TestACertificateIsBelievedUntilItIsNot (PAMv2's Phase 19): a certificate
// from the client CA names its holder; one from another CA, one past its
// expiry and one the CRL revokes are refused, the last as soon as the CRL
// file changes, with no restart.
func TestACertificateIsBelievedUntilItIsNot(t *testing.T) {
	ca := clientcerttest.NewCA(t, "corp-users")
	crl := ca.WriteCRL(t)
	v, err := clientcert.New(ca.File, crl, clientcert.NameCN)
	if err != nil {
		t.Fatal(err)
	}
	dana := ca.Leaf(t, "Dana", "dana@corp.example", time.Now().Add(time.Hour))
	id, err := v.Verify([]*x509.Certificate{dana.Cert})
	if err != nil || id.Name != "Dana" || len(id.SHA256) != 64 || !id.NotAfter.Equal(dana.Cert.NotAfter) {
		t.Fatalf("a good certificate: %+v %v", id, err)
	}
	other := clientcerttest.NewCA(t, "elsewhere").Leaf(t, "Dana", "", time.Now().Add(time.Hour))
	if _, err := v.Verify([]*x509.Certificate{other.Cert}); !errors.Is(err, clientcert.ErrUntrusted) {
		t.Fatalf("another CA's certificate: %v", err)
	}
	old := ca.Leaf(t, "Erin", "", time.Now().Add(-time.Minute))
	if _, err := v.Verify([]*x509.Certificate{old.Cert}); !errors.Is(err, clientcert.ErrExpired) || clientcert.Reason(err) != "certificate-expired" {
		t.Fatalf("an expired certificate: %v", err)
	}
	ca.WriteCRL(t, dana)
	if _, err := v.Verify([]*x509.Certificate{dana.Cert}); !errors.Is(err, clientcert.ErrRevoked) {
		t.Fatalf("revoked, the CRL changed since: %v", err)
	}
	byEmail, _ := clientcert.New(ca.File, "", clientcert.NameEmail)
	if id, err := byEmail.Verify([]*x509.Certificate{ca.Leaf(t, "x", "erin@corp.example", time.Now().Add(time.Hour)).Cert}); err != nil || id.Name != "erin@corp.example" {
		t.Fatalf("mapped by email: %+v %v", id, err)
	}
	if _, err := byEmail.Verify([]*x509.Certificate{ca.Leaf(t, "x", "", time.Now().Add(time.Hour)).Cert}); !errors.Is(err, clientcert.ErrNoName) {
		t.Fatalf("no email to map: %v", err)
	}
	if _, err := clientcert.New(ca.File, "", "upn"); err == nil {
		t.Fatal("an unknown mapping accepted")
	}
}

// TestAHeaderIsReadOnlyWhenTheDeploymentSaysSo (PAMv2's Phase 19): behind a
// proxy that terminates TLS, the certificate in its header is taken only when
// the deployment names the header and the request's TCP peer is one of the
// proxies it names. A header proves no key: from any other peer it is the
// copy of a public certificate anyone may hold, and it is ignored.
func TestAHeaderIsReadOnlyWhenTheDeploymentSaysSo(t *testing.T) {
	ca := clientcerttest.NewCA(t, "corp-users")
	leaf := ca.Leaf(t, "dana", "", time.Now().Add(time.Hour))
	r := httptest.NewRequest("GET", "/api/me", nil)
	r.RemoteAddr = "10.0.0.7:41000"
	r.Header.Set("X-Client-Cert", leaf.Header())
	proxy, _ := clientcert.ParseProxies("10.0.0.7")
	elsewhere, _ := clientcert.ParseProxies("10.9.0.0/16, 192.0.2.1")
	if chain, _ := clientcert.FromRequest(r, "", proxy); chain != nil {
		t.Fatal("a header read with none named")
	}
	if chain, _ := clientcert.FromRequest(r, "X-Client-Cert", nil); chain != nil {
		t.Fatal("a header read with no proxy named")
	}
	if chain, _ := clientcert.FromRequest(r, "X-Client-Cert", elsewhere); chain != nil {
		t.Fatal("a header read from a peer that is not the proxy")
	}
	chain, source := clientcert.FromRequest(r, "X-Client-Cert", proxy)
	if len(chain) != 1 || source != "header" || !chain[0].Equal(leaf.Cert) {
		t.Fatalf("the proxy's header: %v %q", chain, source)
	}
	if _, err := clientcert.ParseProxies("10.0.0.0/8, proxy.internal"); err == nil {
		t.Fatal("a name accepted as a proxy address")
	}
}

// TestEachCAIsHeldToItsOwnCRL: with two client CAs, a certificate is looked up
// in its own issuer's CRL. One CRL for one CA left the other CA's revocations
// unenforced, and refused a certificate of the other CA whose serial that
// CRL happened to name.
func TestEachCAIsHeldToItsOwnCRL(t *testing.T) {
	a, b := clientcerttest.NewCA(t, "corp-a"), clientcerttest.NewCA(t, "corp-b")
	bundle := filepath.Join(t.TempDir(), "cas.pem")
	ra, _ := os.ReadFile(a.File)
	rb, _ := os.ReadFile(b.File)
	if err := os.WriteFile(bundle, append(ra, rb...), 0o600); err != nil {
		t.Fatal(err)
	}
	soon := time.Now().Add(time.Hour)
	ann, bob, carol := a.Leaf(t, "ann", "", soon), b.Leaf(t, "bob", "", soon), b.Leaf(t, "carol", "", soon)
	crls := filepath.Join(t.TempDir(), "client.crl")
	write := func(paths ...string) {
		t.Helper()
		var all []byte
		for _, p := range paths {
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, raw...)
		}
		if err := os.WriteFile(crls, all, 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(time.Duration(len(all)) * time.Millisecond)
		_ = os.Chtimes(crls, at, at)
	}
	// Only corp-a's CRL, and it names carol's serial, which is corp-b's.
	write(a.WriteCRL(t, carol))
	v, err := clientcert.New(bundle, crls, clientcert.NameCN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify([]*x509.Certificate{ann.Cert}); err != nil {
		t.Fatalf("ann, corp-a's, not revoked: %v", err)
	}
	if _, err := v.Verify([]*x509.Certificate{bob.Cert}); !errors.Is(err, clientcert.ErrCRL) {
		t.Fatalf("bob, of a CA with no CRL in the file: %v, want refused", err)
	}
	// Both CAs' CRLs: corp-b revokes bob; carol's serial in corp-a's list
	// means nothing for corp-b's carol.
	pathA := a.WriteCRL(t, carol)
	keepA, _ := os.ReadFile(pathA)
	pathB := b.WriteCRL(t, bob)
	onlyA := filepath.Join(t.TempDir(), "a.crl")
	_ = os.WriteFile(onlyA, keepA, 0o600)
	write(onlyA, pathB)
	if _, err := v.Verify([]*x509.Certificate{bob.Cert}); !errors.Is(err, clientcert.ErrRevoked) {
		t.Fatalf("bob, revoked by corp-b: %v", err)
	}
	if _, err := v.Verify([]*x509.Certificate{carol.Cert}); err != nil {
		t.Fatalf("carol, whose serial only corp-a's list names: %v", err)
	}
	if _, err := v.Verify([]*x509.Certificate{ann.Cert}); err != nil {
		t.Fatalf("ann: %v", err)
	}
}
