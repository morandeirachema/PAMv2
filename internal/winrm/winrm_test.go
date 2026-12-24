package winrm

import (
	"crypto/fips140"
	"encoding/base64"
	"encoding/binary"
	"testing"

	"context"
	mw "github.com/masterzen/winrm"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TestNewClientAuthSelection checks that both auth modes construct a client
// without error (the NTLM path must not mutate shared library defaults).
func TestNewClientAuthSelection(t *testing.T) {
	for _, ntlm := range []bool{false, true} {
		if ntlm && fips140.Enforced() {
			continue // the FIPS build refuses NTLM (MD4, MD5): TestNTLMIsRefusedInTheFIPSBuild
		}
		c := Client{HTTPS: true, NTLM: ntlm}
		endpoint := mw.NewEndpoint("host", 5986, true, false, nil, nil, nil, 0)
		if _, err := c.newClient(endpoint, "CONTOSO\\svc", "pw"); err != nil {
			t.Fatalf("newClient(ntlm=%v): %v", ntlm, err)
		}
	}
	// NTLM construction must not have mutated the library's shared defaults.
	if mw.DefaultParameters.TransportDecorator != nil {
		t.Fatal("NTLM path mutated masterzen/winrm DefaultParameters")
	}
}

// TestRunErrorDoesNotLeakPassword proves that when the upstream WinRM endpoint
// fails, the returned error does not carry the injected credential.
//
// This is the one part of Client.Run worth testing without a real WS-Management
// server. Everything that decides *whether* a command runs — command control,
// session supervision, the just-in-time decrypt, the audit entry — happens
// upstream behind the Runner interface and is tested there. But this function is
// the one place the plaintext password is in scope alongside an error value that
// travels back to a caller and into logs, so a future change that wrapped the
// endpoint or the client config into the error message would leak a vaulted
// secret into the log stream. That regression should break a test, not a
// deployment.
func TestRunErrorDoesNotLeakPassword(t *testing.T) {
	// An endpoint that accepts the connection and fails the WS-Management
	// exchange, so Run reaches its error return without needing a real host.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream is unwell", http.StatusInternalServerError)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	const password = "S3cret-P@ssw0rd-do-not-leak"
	c := Client{Timeout: 5 * time.Second}
	res, err := c.Run(context.Background(), u.Hostname(), port, "Administrator", password, "whoami")
	if err == nil {
		t.Fatal("expected a transport error from a failing endpoint")
	}
	if res.ExitCode != 0 || res.Stdout != "" || res.Stderr != "" {
		t.Fatalf("a failed run returned a populated result: %+v", res)
	}
	if strings.Contains(err.Error(), password) {
		t.Fatalf("the error message contains the vaulted password: %v", err)
	}
}

// TestNTLMIsRefusedInTheFIPSBuild (PAMv2's Phase 22): NTLMv2 is MD4 and MD5,
// which the FIPS build's module refuses, and the client says so by name.
func TestNTLMIsRefusedInTheFIPSBuild(t *testing.T) {
	if !fips140.Enforced() {
		t.Skip("the standard build speaks NTLM")
	}
	c := Client{HTTPS: true, NTLM: true}
	if _, err := c.newClient(mw.NewEndpoint("host", 5986, true, false, nil, nil, nil, 0), "CONTOSO\\svc", "pw"); err == nil || !strings.Contains(err.Error(), "NTLM") {
		t.Fatalf("NTLM in the FIPS build: %v", err)
	}
}

// ntlmChallenge is a CHALLENGE message (MS-NLMP 2.2.1.2) of a host in the
// domain CORP, as the WWW-Authenticate header carries it.
func ntlmChallenge() string {
	const flags = 1<<0 | 1<<2 | 1<<4 | 1<<5 | 1<<9 | 1<<15 | 1<<19 | 1<<23 | 1<<29 | 1<<30 | 1<<31
	name := []byte("C\x00O\x00R\x00P\x00")
	info := append([]byte{2, 0, byte(len(name)), 0}, name...) // MsvAvNbDomainName
	info = append(info, 0, 0, 0, 0)                           // MsvAvEOL
	m := append([]byte("NTLMSSP\x00"), 2, 0, 0, 0)
	field := func(n, at int) {
		m = binary.LittleEndian.AppendUint16(m, uint16(n))
		m = binary.LittleEndian.AppendUint16(m, uint16(n))
		m = binary.LittleEndian.AppendUint32(m, uint32(at))
	}
	field(len(name), 48)
	m = binary.LittleEndian.AppendUint32(m, flags)
	m = append(m, 1, 2, 3, 4, 5, 6, 7, 8) // the server's challenge
	m = append(m, make([]byte, 8)...)
	field(len(info), 48+len(name))
	m = append(append(m, name...), info...)
	return "Negotiate " + base64.StdEncoding.EncodeToString(m)
}

// TestLoginRefused (finding FT) holds what the library says when the host
// refuses the account and password, over each way of signing in, and that
// nothing else is taken for it.
func TestLoginRefused(t *testing.T) {
	status := func(code int, contentType, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if contentType != "" {
				w.Header().Set("Content-Type", contentType)
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}
	// after challenges a client that opens an NTLM exchange, and answers its
	// response to the challenge with code.
	after := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			token, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.Header.Get("Authorization"), "Negotiate "))
			if len(token) > 8 && token[8] == 3 { // AUTHENTICATE
				w.WriteHeader(code)
				return
			}
			w.Header().Set("WWW-Authenticate", ntlmChallenge())
			w.WriteHeader(http.StatusUnauthorized)
		}
	}
	const soap = "application/soap+xml;charset=UTF-8"
	for _, tc := range []struct {
		name    string
		ntlm    bool
		handler http.HandlerFunc
		want    bool
	}{
		{"Basic: 401", false, status(http.StatusUnauthorized, "", ""), true},
		{"Basic: 403", false, status(http.StatusForbidden, "", ""), false},
		{"Basic: 500 whose body speaks of a 401", false, status(http.StatusInternalServerError, soap, "http response error: 401 - no"), false},
		{"Basic: a web server that is not WinRM", false, status(http.StatusOK, "text/html", "http response error: 401 - no"), false},
		{"NTLM: 401 to the answered challenge", true, after(http.StatusUnauthorized), true},
		{"NTLM: 500 to the answered challenge", true, after(http.StatusInternalServerError), false},
		{"NTLM: a host that offers none", true, status(http.StatusUnauthorized, "", ""), false},
		{"NTLM: 401 once signed in, a connection that lost its state", true, after(http.StatusOK), false},
	} {
		if tc.ntlm && fips140.Enforced() {
			continue // refused by name before anything is sent
		}
		srv := httptest.NewServer(tc.handler)
		u, _ := url.Parse(srv.URL)
		port, _ := strconv.Atoi(u.Port())
		_, err := Client{Timeout: 5 * time.Second, NTLM: tc.ntlm}.Run(context.Background(), u.Hostname(), port, "svc", "pw", "ver")
		srv.Close()
		if err == nil || LoginRefused(err) != tc.want {
			t.Errorf("%s: refused=%v, want %v: %v", tc.name, LoginRefused(err), tc.want, err)
		}
	}
	if LoginRefused(nil) {
		t.Error("no error is not a refusal")
	}
}
