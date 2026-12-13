package clientcert_test

import (
	"crypto/x509"
	"errors"
	"net/http/httptest"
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
// the deployment names the header and trusts its hop; otherwise it is ignored.
func TestAHeaderIsReadOnlyWhenTheDeploymentSaysSo(t *testing.T) {
	ca := clientcerttest.NewCA(t, "corp-users")
	leaf := ca.Leaf(t, "dana", "", time.Now().Add(time.Hour))
	r := httptest.NewRequest("GET", "/api/me", nil)
	r.Header.Set("X-Client-Cert", leaf.Header())
	if chain, _ := clientcert.FromRequest(r, "", true); chain != nil {
		t.Fatal("a header read with none named")
	}
	if chain, _ := clientcert.FromRequest(r, "X-Client-Cert", false); chain != nil {
		t.Fatal("a header read from a hop nobody trusts")
	}
	chain, source := clientcert.FromRequest(r, "X-Client-Cert", true)
	if len(chain) != 1 || source != "header" || !chain[0].Equal(leaf.Cert) {
		t.Fatalf("the trusted proxy's header: %v %q", chain, source)
	}
}
