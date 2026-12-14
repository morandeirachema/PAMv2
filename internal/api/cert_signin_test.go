package api_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/clientcert"
	"github.com/morandeirachema/pamv2/internal/clientcert/clientcerttest"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// certServer is the API over real TLS, asking for a client certificate the
// way pam-server does when PAM_CLIENT_CA_FILE is set (and not at all when v
// is nil).
func certServer(t *testing.T, v *clientcert.Verifier, opts api.Options) (*httptest.Server, store.Store) {
	t.Helper()
	mk, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(mk)
	if err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	resolver, err := auth.NewResolver(st, testAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	opts.ClientCert = v
	handler, err := api.New(st, vlt, resolver, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	if v != nil {
		srv.TLS.ClientAuth, srv.TLS.ClientCAs = tls.VerifyClientCertIfGiven, v.Pool()
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, st
}

// holding is a client of srv that presents leaf (none when leaf is nil) and
// records whether the server asked for a certificate at all.
func holding(srv *httptest.Server, leaf *clientcerttest.Leaf, asked *bool) *http.Client {
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if asked != nil {
			*asked = true
		}
		if leaf == nil {
			return &tls.Certificate{}, nil
		}
		return &leaf.TLS, nil
	}
	return &http.Client{Transport: tr}
}

func call(t *testing.T, c *http.Client, srv *httptest.Server, method, path, key string, body any, header map[string]string) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, srv.URL+path, rd)
	if key != "" {
		req.Header.Set("X-API-Key", key)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// TestACertificateSignsAPersonIn is PAMv2's Phase 19 for people: a deployment
// that names no client CA asks no client for a certificate; one that does
// signs a person in with theirs, under the name it gives in the one
// spelling, for no longer than it lasts, and every request of that sign-in
// presents it again, so a revocation refuses the next request; a name with
// no person, and a person with a second factor the certificate does not
// stand for, are refused.
func TestACertificateSignsAPersonIn(t *testing.T) {
	ctx := context.Background()
	ca := clientcerttest.NewCA(t, "corp-users")
	crl := ca.WriteCRL(t)
	dana := ca.Leaf(t, "Dana", "", time.Now().Add(2*time.Hour))
	stranger := ca.Leaf(t, "nobody-here", "", time.Now().Add(2*time.Hour))

	// No client CA: nobody is asked, and the route says so.
	plain, _ := certServer(t, nil, api.Options{})
	asked := false
	if code, _ := call(t, holding(plain, &dana, &asked), plain, http.MethodPost, "/api/login/certificate", "", nil, nil); code != http.StatusServiceUnavailable {
		t.Fatalf("certificate sign-in with no client CA: %d", code)
	}
	if asked {
		t.Fatal("a deployment that names no client CA asked the client for a certificate")
	}

	v, err := clientcert.New(ca.File, crl, clientcert.NameCN)
	if err != nil {
		t.Fatal(err)
	}
	srv, st := certServer(t, v, api.Options{})
	if err := st.CreateUser(ctx, &store.User{Username: "dana", Role: string(auth.RoleAuditor), TokenHash: "unused-" + t.Name(), Active: true}); err != nil {
		t.Fatal(err)
	}
	withCert, without := holding(srv, &dana, &asked), holding(srv, nil, nil)
	code, out := call(t, withCert, srv, http.MethodPost, "/api/login/certificate", "", nil, nil)
	if code != http.StatusCreated || out["username"] != "dana" || out["role"] != string(auth.RoleAuditor) || !asked {
		t.Fatalf("dana's certificate: %d %v (asked %v)", code, out, asked)
	}
	token := out["token"].(string)
	if exp, _ := time.Parse(time.RFC3339Nano, out["expires_at"].(string)); exp.After(dana.Cert.NotAfter) {
		t.Fatalf("the sign-in outlives its certificate: %v > %v", exp, dana.Cert.NotAfter)
	}
	if code, me := call(t, withCert, srv, http.MethodGet, "/api/me", token, nil, nil); code != http.StatusOK || me["name"] != "dana" {
		t.Fatalf("a request with the certificate: %d %v", code, me)
	}
	if code, _ := call(t, without, srv, http.MethodGet, "/api/audit", token, nil, nil); code != http.StatusForbidden {
		t.Fatalf("the token without its certificate: %d", code)
	}

	// Revoked: refused at the next request, with nothing restarted.
	ca.WriteCRL(t, dana)
	if code, _ := call(t, withCert, srv, http.MethodGet, "/api/audit", token, nil, nil); code != http.StatusForbidden {
		t.Fatalf("a revoked certificate's next request: %d", code)
	}
	denied := false
	for _, e := range auditRows(t, st, "authz.denied") {
		denied = denied || strings.Contains(e.Detail, "reason:certificate-revoked")
	}
	if !denied {
		t.Fatal("the revocation's refusal is not recorded")
	}
	if code, _ := call(t, withCert, srv, http.MethodPost, "/api/login/certificate", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("a revoked certificate signs in again: %d", code)
	}

	// A name with no person.
	if code, _ := call(t, holding(srv, &stranger, nil), srv, http.MethodPost, "/api/login/certificate", "", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("a certificate naming nobody: %d", code)
	}
	// A person with a confirmed second factor, which the certificate does
	// not stand for here.
	erin := ca.Leaf(t, "erin", "", time.Now().Add(time.Hour))
	if err := st.CreateUser(ctx, &store.User{Username: "erin", Role: string(auth.RoleUser), TokenHash: "unused-erin", Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertMFAEnrollment(ctx, &store.MFAEnrollment{Username: "erin", SecretEnc: "v2:x", Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if code, out := call(t, holding(srv, &erin, nil), srv, http.MethodPost, "/api/login/certificate", "", nil, nil); code != http.StatusUnauthorized || out["mfa_required"] != true {
		t.Fatalf("a person with a second factor: %d %v", code, out)
	}
	// Where the deployment says the certificate is the second factor, it is.
	asFactor, st2 := certServer(t, v, api.Options{ClientCertMFA: true})
	if err := st2.CreateUser(ctx, &store.User{Username: "erin", Role: string(auth.RoleUser), TokenHash: "unused-erin2", Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := st2.UpsertMFAEnrollment(ctx, &store.MFAEnrollment{Username: "erin", SecretEnc: "v2:x", Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if code, out := call(t, holding(asFactor, &erin, nil), asFactor, http.MethodPost, "/api/login/certificate", "", nil, nil); code != http.StatusCreated {
		t.Fatalf("the certificate as the second factor: %d %v", code, out)
	}
	// A locked person gets no session, whichever source.
	lockedUntil := time.Now().Add(time.Hour)
	u, _ := st2.GetUserByUsername(ctx, "erin")
	if err := st2.SetUserLock(ctx, u.ID, "incident", &lockedUntil); err != nil {
		t.Fatal(err)
	}
	if code, _ := call(t, holding(asFactor, &erin, nil), asFactor, http.MethodPost, "/api/login/certificate", "", nil, nil); code != http.StatusForbidden {
		t.Fatalf("a locked person's certificate: %d", code)
	}
}

// TestACertificateHeaderOnlyFromATrustedHop (PAMv2's Phase 19): behind a
// proxy that terminates TLS, the certificate it forwards in a header signs a
// person in only when the deployment names the header and the request comes
// from a proxy address it names; otherwise the header is ignored. A trusted
// hop count alone admitted it, so anyone holding a copy of a person's public
// certificate could sign in as them.
func TestACertificateHeaderOnlyFromATrustedHop(t *testing.T) {
	ctx := context.Background()
	ca := clientcerttest.NewCA(t, "corp-users")
	dana := ca.Leaf(t, "dana", "", time.Now().Add(time.Hour))
	v, err := clientcert.New(ca.File, "", clientcert.NameCN)
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"X-Client-Cert": dana.Header()}
	for _, tc := range []struct {
		name    string
		hops    int
		proxies string
		want    int
	}{
		{"no trusted hop", 0, "", http.StatusUnauthorized},
		{"a trusted hop and no proxy named", 1, "", http.StatusUnauthorized},
		{"a peer that is not the proxy", 1, "10.9.9.9", http.StatusUnauthorized},
		{"the proxy", 1, "127.0.0.1/32", http.StatusCreated},
	} {
		proxies, err := clientcert.ParseProxies(tc.proxies)
		if err != nil {
			t.Fatal(err)
		}
		srv, st := newTestServerOpts(t, nil, api.Options{ClientCert: v, ClientCertHeader: "X-Client-Cert", ClientCertProxies: proxies, TrustedProxyHops: tc.hops})
		if err := st.CreateUser(ctx, &store.User{Username: "dana", Role: string(auth.RoleUser), TokenHash: "unused-" + tc.name, Active: true}); err != nil {
			t.Fatal(err)
		}
		code, out := call(t, srv.Client(), srv, http.MethodPost, "/api/login/certificate", "", nil, hdr)
		if code != tc.want {
			t.Fatalf("%s: %d %v", tc.name, code, out)
		}
		if code == http.StatusCreated {
			if code, _ := call(t, srv.Client(), srv, http.MethodGet, "/api/me", out["token"].(string), nil, hdr); code != http.StatusOK {
				t.Fatalf("%s: the header's next request: %d", tc.name, code)
			}
			if code, _ := call(t, srv.Client(), srv, http.MethodGet, "/api/targets", out["token"].(string), nil, nil); code != http.StatusForbidden {
				t.Fatalf("%s: a request without the header: %d", tc.name, code)
			}
		}
	}
}

// TestWhatACertificateSignInMakesEndsWithIt (fixed in v0.3.1): a token made by
// a sign-in by certificate is held to that certificate as the sign-in is, so
// a revocation ends it too; and a sign-in by certificate makes no personal
// token, which nothing would hold to it. An extension token made from one
// kept revealing secrets after the certificate was revoked.
func TestWhatACertificateSignInMakesEndsWithIt(t *testing.T) {
	ctx := context.Background()
	ca := clientcerttest.NewCA(t, "corp-users")
	crl := ca.WriteCRL(t)
	dana := ca.Leaf(t, "dana", "", time.Now().Add(2*time.Hour))
	v, err := clientcert.New(ca.File, crl, clientcert.NameCN)
	if err != nil {
		t.Fatal(err)
	}
	srv, st := certServer(t, v, api.Options{ExtensionTokenTTL: time.Hour})
	if err := st.CreateUser(ctx, &store.User{Username: "dana", Role: string(auth.RoleAdmin), TokenHash: "unused-" + t.Name(), Active: true}); err != nil {
		t.Fatal(err)
	}
	withCert := holding(srv, &dana, nil)
	code, out := call(t, withCert, srv, http.MethodPost, "/api/login/certificate", "", nil, nil)
	if code != http.StatusCreated {
		t.Fatalf("dana's certificate: %d %v", code, out)
	}
	token := out["token"].(string)
	if code, out := call(t, withCert, srv, http.MethodPost, "/api/me/tokens", token, map[string]any{"name": "laptop", "expires_in_days": 30}, nil); code != http.StatusConflict {
		t.Fatalf("a personal token from a sign-in by certificate: %d %v", code, out)
	}
	code, out = call(t, withCert, srv, http.MethodPost, "/api/extension-token", token, nil, nil)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("an extension token: %d %v", code, out)
	}
	ext, _ := out["token"].(string)
	if ext == "" {
		t.Fatalf("no extension token in %v", out)
	}
	sessions, err := st.ListSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bound := 0
	for _, s := range sessions {
		if s.Scope == auth.SessionScopeExtension && s.CertSHA256 != "" {
			bound++
		}
	}
	if bound != 1 {
		t.Fatalf("the extension token is not bound to the certificate (%d bound)", bound)
	}
	// Before: past every gate, to a credential that does not exist.
	if code, out := call(t, withCert, srv, http.MethodPost, "/api/credentials/999/reveal", ext, nil, nil); code != http.StatusNotFound {
		t.Fatalf("the extension token before the revocation: %d %v", code, out)
	}
	ca.WriteCRL(t, dana)
	if code, _ := call(t, withCert, srv, http.MethodPost, "/api/credentials/999/reveal", ext, nil, nil); code != http.StatusForbidden {
		t.Fatalf("the extension token after the certificate's revocation: %d", code)
	}
}
