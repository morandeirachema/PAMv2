package api_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/internal/clientcert"
)

const mtlsPolicy = `
rules:
  - id: read-by-mtls
    tool: ssh_exec
    when: { caller.proof: mtls, args.command: uptime }
    effect: allow
  - id: change-by-mtls
    tool: ssh_exec
    when: { caller.proof: mtls }
    effect: require_approval
    approvers: [sre-oncall]
    reason: "a change"
`

// mtlsRPC is one JSON-RPC request to the agents' door over c, with no
// Authorization: whatever authenticates it is the TLS client certificate.
func mtlsRPC(t *testing.T, c *http.Client, url, session, method string, params any) (*http.Response, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, _ := http.NewRequest("POST", url+"/mcp", bytes.NewReader(body))
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp, out
}

// TestAnX509SVIDAtTheAgentsDoor is PAMv2's Phase 19 for agents: an issuer
// declared `spiffe: {x509: true}` takes the workload's X.509-SVID presented
// as the TLS client certificate, verified by its bundle's X.509 authority and
// bound to the agent bound to that SPIFFE ID; the call runs and every row
// says proof:mtls; policy reads caller.proof as mtls, so the same workload's
// bearer JWT-SVID, which proves nothing, is not allowed what a rule keeps for
// mTLS; a parked call keeps how it was proven; and an SVID of another
// authority, or of a SPIFFE ID nobody is bound to, is refused.
func TestAnX509SVIDAtTheAgentsDoor(t *testing.T) {
	spire := jwtidtest.New(t, "pamvmcp")
	spire.X509Authority(t)
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: spire.URL, JWKSURL: spire.BundleURL(), Audience: "pamvmcp", Scopes: jwtid.ScopesIgnore,
		SPIFFE: &jwtid.SPIFFE{TrustDomain: exactDomain, X509: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if !jv.AcceptsX509() {
		t.Fatal("an issuer declared x509 does not take X.509-SVIDs")
	}
	// Not declared x509: the door asks no client for a certificate.
	if jwtOnly, err := jwtid.New([]jwtid.Issuer{{Issuer: spire.URL, JWKSURL: spire.BundleURL(), Audience: "pamvmcp", Scopes: jwtid.ScopesIgnore,
		SPIFFE: &jwtid.SPIFFE{TrustDomain: exactDomain}}}); err != nil || jwtOnly.AcceptsX509() {
		t.Fatalf("an issuer not declared x509: %v %v", jwtOnly.AcceptsX509(), err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	ssh := sshtest.Start(t, "root", "vaulted-pw")
	workloads := agentid.NewJWTVerifier(get, late)
	h := newMCPHarnessWith(t, mtlsPolicy, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, workloads)
		o.AgentCerts = workloads.VerifyX509
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
	})
	late.st = h.st
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "olivia", "role": "approver", "groups": []string{"sre-oncall"}}, nil), 201)
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "deployer", "owner": "olivia", "identity": map[string]any{"issuer": spire.URL, "subject": exactWorkload}}, nil), 201)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "web", "host": ssh.Host, "port": ssh.Port}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": "deployer"}, nil), 201)

	door := httptest.NewUnstartedServer(h.server.Handler())
	door.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequestClientCert}
	door.StartTLS()
	t.Cleanup(door.Close)
	holding := func(cert *tls.Certificate) *http.Client {
		tr := door.Client().Transport.(*http.Transport).Clone()
		if cert != nil {
			tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
		}
		return &http.Client{Transport: tr}
	}
	session := func(c *http.Client) (string, int) {
		resp, _ := mtlsRPC(t, c, door.URL, "", "initialize", map[string]any{"protocolVersion": "2025-03-26", "clientInfo": map[string]any{"name": "svid-client", "version": "1"}})
		return resp.Header.Get("Mcp-Session-Id"), resp.StatusCode
	}
	svid := spire.SVID(t, exactWorkload)
	c := holding(&svid)
	sid, code := session(c)
	if code != 200 || sid == "" {
		t.Fatalf("initialize with an X.509-SVID: %d", code)
	}
	_, out := mtlsRPC(t, c, door.URL, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "web", "command": "uptime"}})
	res := callResult(t, out)
	if res["status"] != "executed" {
		t.Fatalf("the X.509-SVID's call: %v", res)
	}
	for _, row := range chainOf(t, h, res["call_id"].(string)) {
		if row.Actor != "deployer" || broker.ParseFields(row.Detail)["proof"] != "mtls" {
			t.Fatalf("a row of the X.509-SVID's call: %+v", row)
		}
	}
	// Parked, it keeps how it was proven.
	_, out = mtlsRPC(t, c, door.URL, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "web", "command": "id"}})
	if res := callResult(t, out); res["status"] != "pending_approval" {
		t.Fatalf("a change by mTLS: %v", res)
	}
	parked, err := h.st.ListParkedCalls(context.Background(), time.Now())
	if err != nil || len(parked) != 1 || !parked[0].Proven || parked[0].Proof != "mtls" {
		t.Fatalf("the parked call: %+v %v", parked, err)
	}

	// The same workload's bearer JWT-SVID proves nothing: no rule allows it.
	bearer := spire.Token(t, "ES256", jwtidtest.Claims{Sub: exactWorkload, NoIss: true})
	if res := call(h, bearer, "ssh_exec", map[string]any{"target": "web", "command": "uptime"}); res["status"] == "executed" {
		t.Fatalf("a bearer did what policy keeps for mTLS: %v", res)
	}

	// Refused: an SVID of another authority, and one nobody is bound to.
	other := jwtidtest.New(t, "pamvmcp")
	other.X509Authority(t)
	forged := other.SVID(t, exactWorkload)
	stranger := spire.SVID(t, "spiffe://prod.example.org/ns/agents/sa/someone-else")
	for name, cert := range map[string]*tls.Certificate{"another authority": &forged, "an unbound SPIFFE ID": &stranger} {
		if _, code := session(holding(cert)); code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, code)
		}
	}
	if _, code := session(holding(nil)); code != http.StatusUnauthorized {
		t.Errorf("no certificate and no bearer: %d", code)
	}
	if n := len(ssh.Commands()); n != 1 {
		t.Fatalf("the host ran %d commands, want the one allowed", n)
	}
}

// TestAnSVIDHeaderOnlyFromTheProxy: behind a proxy that terminates TLS, an
// agent's X.509-SVID forwarded in PAM_CLIENT_CERT_HEADER is taken only from a
// TCP peer in PAM_CLIENT_CERT_PROXIES. A header proves no key, and an SVID is
// public: with a trusted hop count alone, anyone holding a copy of one was
// the agent, proven by mTLS.
func TestAnSVIDHeaderOnlyFromTheProxy(t *testing.T) {
	spire := jwtidtest.New(t, "pamvmcp")
	spire.X509Authority(t)
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: spire.URL, JWKSURL: spire.BundleURL(), Audience: "pamvmcp", Scopes: jwtid.ScopesIgnore,
		SPIFFE: &jwtid.SPIFFE{TrustDomain: exactDomain, X509: true}}})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	svid := spire.SVID(t, exactWorkload)
	header := url.QueryEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: svid.Certificate[0]})))
	for _, tc := range []struct {
		name, proxies string
		want          int
	}{
		{"a trusted hop and no proxy named", "", http.StatusUnauthorized},
		{"a peer that is not the proxy", "10.9.9.9", http.StatusUnauthorized},
		{"the proxy", "127.0.0.1", http.StatusOK},
	} {
		proxies, err := clientcert.ParseProxies(tc.proxies)
		if err != nil {
			t.Fatal(err)
		}
		late := &lateStore{}
		workloads := agentid.NewJWTVerifier(get, late)
		h := newMCPHarnessWith(t, mtlsPolicy, func(o *api.Options) {
			o.Issuers = get
			o.Agents = agentid.Chain(o.Agents, workloads)
			o.AgentCerts = workloads.VerifyX509
			o.TrustedProxyHops = 1
			o.ClientCertHeader = "X-Client-Cert"
			o.ClientCertProxies = proxies
		})
		late.st = h.st
		h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "olivia", "role": "approver"}, nil), 201)
		h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "deployer", "owner": "olivia", "identity": map[string]any{"issuer": spire.URL, "subject": exactWorkload}}, nil), 201)
		door := httptest.NewServer(h.server.Handler())
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-03-26", "clientInfo": map[string]any{"name": "svid-client", "version": "1"}}})
		req, _ := http.NewRequest("POST", door.URL+"/mcp", bytes.NewReader(body))
		req.Header.Set("X-Client-Cert", header)
		resp, err := door.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		door.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}
}
