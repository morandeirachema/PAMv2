// Package clientcert verifies a person's X.509 client certificate (PAMv2's
// Phase 19): a chain to a client CA the deployment names, a CRL re-read when
// its file changes, the validity window read at every use, and the name the
// certificate gives, in the one spelling (auth.CanonicalName is the caller's).
//
// It decides who a certificate says the holder is and whether that is still
// believed; whether that person may sign in is the server's (a row, a lock,
// the source gates). A certificate from a header is believed only when the
// deployment said its proxy sets that header (FromRequest); the chain is
// verified here either way, so a header carries no certificate the CA did
// not issue.
package clientcert

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// What a refusal was, for the record (`reason:certificate-<kind>`).
var (
	ErrAbsent    = errors.New("absent")
	ErrUntrusted = errors.New("untrusted")
	ErrExpired   = errors.New("expired")
	ErrRevoked   = errors.New("revoked")
	ErrNoName    = errors.New("no-name")
	ErrCRL       = errors.New("crl-unreadable")
)

// The names a certificate can be mapped by (PAM_CLIENT_CERT_NAME).
const (
	NameCN    = "cn"    // the subject's common name
	NameEmail = "email" // the first rfc822Name subject alternative name
	NameDNS   = "dns"   // the first dNSName subject alternative name
)

// maxCertBytes bounds a certificate taken from a header.
const maxCertBytes = 16 << 10

// Verifier verifies client certificates against one CA bundle and, when a CRL
// file is named, the revocations in it.
type Verifier struct {
	roots   *x509.CertPool
	cas     []*x509.Certificate
	name    string
	crlPath string
	now     func() time.Time

	mu      sync.Mutex
	crlMod  time.Time
	crlSize int64
	crls    map[string]*crlOf // by the issuing client CA's DER
}

// crlOf is one client CA's current CRL.
type crlOf struct {
	number  *big.Int
	revoked map[string]bool // serial numbers, hex
	until   time.Time       // its NextUpdate; zero when it names none
}

// Identity is what a good certificate says.
type Identity struct {
	Name     string    // as the certificate gives it; the caller canonicalizes
	SHA256   string    // the leaf's fingerprint, hex
	NotAfter time.Time // the leaf's expiry
}

// New reads the CA bundle at caPath; crlPath, when set, is read now and again
// whenever its file changes. It holds one CRL per client CA that issues
// certificates (PEM blocks one after another, or one DER CRL); with it set, a
// certificate is checked against its own issuer's CRL, and one whose issuer
// has none there is refused. name is NameCN (the default), NameEmail or
// NameDNS.
func New(caPath, crlPath, name string) (*Verifier, error) {
	raw, err := os.ReadFile(caPath) // #nosec G304 -- the operator's PAM_CLIENT_CA_FILE
	if err != nil {
		return nil, fmt.Errorf("clientcert: read the client CA file: %w", err)
	}
	v := &Verifier{roots: x509.NewCertPool(), name: name, crlPath: crlPath, now: time.Now}
	if v.name == "" {
		v.name = NameCN
	}
	switch v.name {
	case NameCN, NameEmail, NameDNS:
	default:
		return nil, fmt.Errorf("clientcert: PAM_CLIENT_CERT_NAME is %q: cn, email or dns", name)
	}
	for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("clientcert: a client CA: %w", err)
		}
		if !c.IsCA {
			return nil, fmt.Errorf("clientcert: %q in the client CA file is not a CA", c.Subject.String())
		}
		v.roots.AddCert(c)
		v.cas = append(v.cas, c)
	}
	if len(v.cas) == 0 {
		return nil, errors.New("clientcert: the client CA file holds no certificate")
	}
	if crlPath != "" {
		if err := v.reloadCRL(); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// Pool is the CA pool, for the TLS listener's ClientCAs.
func (v *Verifier) Pool() *x509.CertPool { return v.roots }

// Verify verifies a chain (the leaf first) as of now: issued by a client CA
// for client authentication, within its validity window, not revoked by the
// current CRL, and naming someone.
func (v *Verifier) Verify(chain []*x509.Certificate) (Identity, error) {
	if len(chain) == 0 || chain[0] == nil {
		return Identity{}, ErrAbsent
	}
	leaf, now := chain[0], v.now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return Identity{}, ErrExpired
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: v.roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return Identity{}, ErrUntrusted
	}
	if v.crlPath != "" {
		revoked, err := v.isRevoked(leaf, chains)
		if err != nil {
			return Identity{}, err
		}
		if revoked {
			return Identity{}, ErrRevoked
		}
	}
	name := v.nameOf(leaf)
	if name == "" {
		return Identity{}, ErrNoName
	}
	sum := sha256.Sum256(leaf.Raw)
	return Identity{Name: name, SHA256: hex.EncodeToString(sum[:]), NotAfter: leaf.NotAfter}, nil
}

func (v *Verifier) nameOf(c *x509.Certificate) string {
	switch v.name {
	case NameEmail:
		if len(c.EmailAddresses) > 0 {
			return c.EmailAddresses[0]
		}
	case NameDNS:
		if len(c.DNSNames) > 0 {
			return c.DNSNames[0]
		}
	default:
		return c.Subject.CommonName
	}
	return ""
}

// isRevoked reads the CRLs again when their file changed, then looks the
// leaf's serial up in the CRL of the CA that issued it, for each chain it
// verified by. A CRL that cannot be read, or that is past its NextUpdate,
// refuses every certificate, and so does an issuer with no CRL in the file:
// a list that might name this one is not ignored, nor one that is missing.
// A serial is only ever looked up in its own issuer's list, where it means
// something.
func (v *Verifier) isRevoked(leaf *x509.Certificate, chains [][]*x509.Certificate) (bool, error) {
	if fi, err := os.Stat(v.crlPath); err != nil {
		return false, ErrCRL
	} else {
		v.mu.Lock()
		changed := !fi.ModTime().Equal(v.crlMod) || fi.Size() != v.crlSize
		v.mu.Unlock()
		if changed {
			if err := v.reloadCRL(); err != nil {
				return false, ErrCRL
			}
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	serial, checked := leaf.SerialNumber.Text(16), false
	for _, chain := range chains {
		if len(chain) < 2 {
			continue
		}
		crl := v.crls[string(chain[1].Raw)]
		if crl == nil {
			continue
		}
		if !crl.until.IsZero() && v.now().After(crl.until) {
			return false, ErrCRL
		}
		if crl.revoked[serial] {
			return true, nil
		}
		checked = true
	}
	if !checked {
		return false, ErrCRL // no CRL of this certificate's issuer
	}
	return false, nil
}

// reloadCRL reads the CRL file (PEM or DER), checks it was signed by one of
// the client CAs, and replaces the revocations held.
func (v *Verifier) reloadCRL() error {
	fi, err := os.Stat(v.crlPath)
	if err != nil {
		return fmt.Errorf("clientcert: the CRL file: %w", err)
	}
	raw, err := os.ReadFile(v.crlPath) // #nosec G304 -- the operator's PAM_CLIENT_CRL_FILE
	if err != nil {
		return fmt.Errorf("clientcert: the CRL file: %w", err)
	}
	var ders [][]byte
	for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
		if block.Type == "X509 CRL" {
			ders = append(ders, block.Bytes)
		}
	}
	if len(ders) == 0 {
		ders = [][]byte{raw} // one DER CRL
	}
	crls := make(map[string]*crlOf, len(ders))
	for i, der := range ders {
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			return fmt.Errorf("clientcert: CRL %d: %w", i+1, err)
		}
		var issuer *x509.Certificate
		for _, ca := range v.cas {
			if crl.CheckSignatureFrom(ca) == nil {
				issuer = ca
				break
			}
		}
		if issuer == nil {
			return fmt.Errorf("clientcert: CRL %d is not signed by a client CA", i+1)
		}
		key := string(issuer.Raw)
		if prev := crls[key]; prev != nil && crl.Number != nil && prev.number != nil && crl.Number.Cmp(prev.number) <= 0 {
			continue // an older CRL of the same CA
		}
		revoked := make(map[string]bool, len(crl.RevokedCertificateEntries))
		for _, e := range crl.RevokedCertificateEntries {
			revoked[e.SerialNumber.Text(16)] = true
		}
		crls[key] = &crlOf{number: crl.Number, revoked: revoked, until: crl.NextUpdate}
	}
	v.mu.Lock()
	v.crls, v.crlMod, v.crlSize = crls, fi.ModTime(), fi.Size()
	v.mu.Unlock()
	return nil
}

// ParseProxies reads PAM_CLIENT_CERT_PROXIES: the addresses of the proxies
// that terminate TLS and forward a client certificate in a header, as a
// comma-separated list of IP addresses and CIDR prefixes. Empty is none.
func ParseProxies(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(list, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("clientcert: %q is neither an address nor a prefix", f)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// fromProxy reports whether r's TCP peer, which no header can move, is one of
// proxies.
func fromProxy(r *http.Request, proxies []netip.Prefix) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	for _, p := range proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// FromRequest is the certificate chain a request presents: the one its own
// TLS connection presented, or, only when header is set and the request's TCP
// peer is one of proxies, the URL-escaped PEM in that header (what nginx's
// $ssl_client_escaped_cert gives). A header carries no proof of the key: only
// the proxy's handshake proves it, so a header from any other peer is never
// read, whatever PAM_TRUSTED_PROXY_HOPS says. It verifies nothing.
func FromRequest(r *http.Request, header string, proxies []netip.Prefix) ([]*x509.Certificate, string) {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		return r.TLS.PeerCertificates, "tls"
	}
	if header == "" || !fromProxy(r, proxies) {
		return nil, ""
	}
	val := r.Header.Get(header)
	if val == "" || len(val) > 3*maxCertBytes {
		return nil, ""
	}
	pemText, err := url.QueryUnescape(val)
	if err != nil {
		return nil, ""
	}
	var chain []*x509.Certificate
	rest := []byte(strings.TrimSpace(pemText))
	for block, more := pem.Decode(rest); block != nil; block, more = pem.Decode(more) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ""
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, ""
	}
	return chain, "header"
}

// Reason is the record's word for a refusal: `certificate-<kind>`.
func Reason(err error) string {
	for _, e := range []error{ErrAbsent, ErrUntrusted, ErrExpired, ErrRevoked, ErrNoName, ErrCRL} {
		if errors.Is(err, e) {
			return "certificate-" + e.Error()
		}
	}
	return "certificate-refused"
}
