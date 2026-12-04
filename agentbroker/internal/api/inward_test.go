package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/clientkey"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp/mcptest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/netguard"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthlogin/oauthtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 63 — fetches that cannot be turned inward.

// world is the network a hostile upstream lives in, as the guard sees it:
// names with the addresses they resolve to, some public, some inside. Every
// one of them is in fact served by one listener on loopback, so a fetch the
// guard lets through is answered and a fetch it wrongly let through would be
// too. The dialer is the only place that knows; it records what it was asked
// to connect to and redirects the addresses of the hosts that exist.
type world struct {
	t    *testing.T
	srv  *httptest.Server
	port string
	// names resolve; exists are the addresses something listens on.
	names  map[string][]string
	exists map[string]bool

	mu     sync.Mutex
	dialed []string
	seen   map[string]int // "host path" of every request served
	say    said
}

// said is what the upstream and its authorization server answer.
type said struct {
	prm       string   // the resource_metadata of the upstream's 401 ("" names none)
	servers   []string // the resource's authorization_servers
	authorize string   // the endpoints the server's metadata names ("" = its own)
	token     string
	register  string
	revoke    string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, seen: map[string]int{}, names: map[string][]string{
		"mcp.public.example":  {"203.0.113.10"},
		"as.public.example":   {"203.0.113.9"},
		"as.internal.example": {"10.0.0.9"},
		"inside.example":      {"10.0.0.5"},
		"local.example":       {"127.0.0.1"},
		"two.example":         {"203.0.113.8", "10.0.0.5"},
	}, exists: map[string]bool{"203.0.113.10": true, "203.0.113.9": true, "10.0.0.9": true}}
	w.srv = httptest.NewServer(http.HandlerFunc(w.serve))
	t.Cleanup(w.srv.Close)
	_, w.port, _ = net.SplitHostPort(strings.TrimPrefix(w.srv.URL, "http://"))
	return w
}

func (w *world) at(host, path string) string { return "http://" + host + ":" + w.port + path }

func (w *world) guard(listed ...string) *netguard.Guard {
	g := netguard.New(listed)
	g.Lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range w.names[host] {
			out = append(out, netip.MustParseAddr(a))
		}
		if len(out) == 0 {
			return nil, errors.New("no such host")
		}
		return out, nil
	}
	g.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		w.mu.Lock()
		w.dialed = append(w.dialed, addr)
		w.mu.Unlock()
		host, _, _ := net.SplitHostPort(addr)
		if !w.exists[host] {
			return nil, errors.New("no route to " + addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", w.port))
	}
	return g
}

func (w *world) serve(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.seen[r.Host+" "+r.URL.Path]++
	say := w.say
	w.mu.Unlock()
	answer := func(status int, v any) {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		_ = json.NewEncoder(rw).Encode(v)
	}
	or := func(v, def string) string {
		if v != "" {
			return v
		}
		return def
	}
	switch r.URL.Path {
	case "/mcp":
		challenge := "Bearer"
		if say.prm != "" {
			challenge = `Bearer resource_metadata="` + say.prm + `"`
		}
		rw.Header().Set("WWW-Authenticate", challenge)
		rw.WriteHeader(http.StatusUnauthorized)
	case "/.well-known/oauth-protected-resource/mcp", "/prm":
		answer(200, map[string]any{"resource": w.at("mcp.public.example", "/mcp"), "authorization_servers": say.servers})
	case "/.well-known/oauth-authorization-server":
		self := "http://" + r.Host
		answer(200, map[string]any{"issuer": self,
			"authorization_endpoint":   or(say.authorize, "https://as.public.example/authorize"),
			"token_endpoint":           or(say.token, self+"/token"),
			"registration_endpoint":    or(say.register, self+"/register"),
			"revocation_endpoint":      or(say.revoke, self+"/revoke"),
			"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"}})
	case "/register":
		answer(201, map[string]any{"client_id": "dyn-1", "client_secret": "registered-secret-0123456789", "token_endpoint_auth_method": "client_secret_basic"})
	default:
		http.NotFound(rw, r)
	}
}

// TestServerNamedFetchesStayOutside: an upstream on the public internet that
// takes an OAuth login, and what it, its resource metadata and its
// authorization server may make PAMvMCP fetch. Nothing inside: not a
// loopback port, not the cloud metadata address, not a private host, by
// address or by a name that resolves to one, at discovery or as an endpoint
// for later. Each is refused before a connection is attempted, and the
// start says why. A host the operator listed is reached. The consent goes
// to https only.
func TestServerNamedFetchesStayOutside(t *testing.T) {
	w := newWorld(t)
	h := newMCPHarnessWith(t, loginPolicy, func(o *api.Options) {
		loginOptions(o)
		o.NetGuard = w.guard("as.internal.example")
	})
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "notes", "kind": "mcp", "url": w.at("mcp.public.example", "/mcp")}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	start := func(say said) (int, string) {
		t.Helper()
		w.mu.Lock()
		w.say = say
		w.mu.Unlock()
		var out map[string]any
		resp := h.do("POST", fmt.Sprintf("/api/targets/%d/oauth/start", tid), adminKey, nil, &out)
		return resp.StatusCode, fmt.Sprint(out["error"]) + fmt.Sprint(out["authorization_url"])
	}
	public := []string{w.at("as.public.example", "")}

	// The honest case: a public upstream, a public authorization server.
	if code, body := start(said{servers: public}); code != 200 || !strings.Contains(body, "https://as.public.example/authorize?") {
		t.Fatalf("a public upstream with a public authorization server: %d %s", code, body)
	}
	inward := func() []string {
		w.mu.Lock()
		defer w.mu.Unlock()
		var out []string
		for _, addr := range w.dialed {
			host, _, _ := net.SplitHostPort(addr)
			if a, err := netip.ParseAddr(host); err != nil || (netguard.Class(a) != "" && host != "10.0.0.9") {
				out = append(out, addr)
			}
		}
		for where, n := range w.seen {
			if n > 0 && (strings.HasPrefix(where, "127.0.0.1") || strings.HasPrefix(where, "local.example") || strings.HasPrefix(where, "inside.example") || strings.HasPrefix(where, "two.example")) {
				out = append(out, "served: "+where)
			}
		}
		return out
	}
	if got := inward(); len(got) != 0 {
		t.Fatalf("the honest login reached inside: %v", got)
	}

	for name, c := range map[string]struct {
		say  said
		says []string
	}{
		"the 401 names metadata on a loopback port": {said{prm: w.srv.URL + "/prm", servers: public}, []string{"loopback", "PAM_OAUTH_PRIVATE_HOSTS"}},
		"the 401 names the cloud metadata address":  {said{prm: "http://169.254.169.254/latest/meta-data/iam/", servers: public}, []string{"link-local"}},
		"the 401 names a name for loopback":         {said{prm: w.at("local.example", "/prm"), servers: public}, []string{"loopback", "local.example resolves to 127.0.0.1"}},
		"the 401 names a private address":           {said{prm: "http://10.0.0.5/prm", servers: public}, []string{"private"}},
		"the resource names a server on loopback":   {said{servers: []string{w.srv.URL}}, []string{"loopback"}},
		"the resource names a private server":       {said{servers: []string{w.at("inside.example", "")}}, []string{"private", "inside.example resolves to 10.0.0.5"}},
		"the resource names a name of two answers":  {said{servers: []string{w.at("two.example", "")}}, []string{"private"}},
		"the resource names the metadata address":   {said{servers: []string{"http://169.254.169.254"}}, []string{"link-local"}},
		"the server names a token endpoint inside":  {said{servers: public, token: w.srv.URL + "/token"}, []string{"token_endpoint", "loopback"}},
		"the server names a registration inside":    {said{servers: public, register: "http://10.0.0.5/register"}, []string{"registration_endpoint", "private"}},
		"the server names a revocation inside":      {said{servers: public, revoke: w.at("inside.example", "/revoke")}, []string{"revocation_endpoint", "private"}},
		"the server asks for consent over http":     {said{servers: public, authorize: "http://as.public.example/authorize"}, []string{"consent is asked over https only"}},
		"the server asks for consent at no URL":     {said{servers: public, authorize: "javascript:alert(1)"}, []string{"authorization_endpoint"}},
	} {
		before := trailCount(t, h, store.ActionOAuthLoginFailed, "stage:discovery")
		code, body := start(c.say)
		if code != 502 {
			t.Errorf("%s: %d %s, want it refused", name, code, body)
			continue
		}
		for _, want := range c.says {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the refusal does not say %q: %s", name, want, body)
			}
		}
		if got := inward(); len(got) != 0 {
			t.Fatalf("%s: something inside was reached: %v", name, got)
		}
		if after := trailCount(t, h, store.ActionOAuthLoginFailed, "stage:discovery"); after != before+1 {
			t.Errorf("%s: %d failure rows, want one more than %d", name, after, before)
		}
	}
	// No refused start left a login behind (each start replaces the pending
	// one before it looks, so the honest one's is gone too).
	var creds []map[string]any
	h.want(h.do("GET", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, nil, &creds), 200)
	if len(creds) != 0 {
		t.Fatalf("credentials after the refusals: %v", creds)
	}

	// A private authorization server the operator listed is reached, by the
	// address its name resolved to.
	if code, body := start(said{servers: []string{w.at("as.internal.example", "")}}); code != 200 {
		t.Fatalf("a listed private authorization server: %d %s", code, body)
	}
	w.mu.Lock()
	reached := slices.Contains(w.dialed, "10.0.0.9:"+w.port)
	w.mu.Unlock()
	if !reached {
		t.Fatalf("the listed host was not connected to by its address: %v", w.dialed)
	}
	// The same server, with nothing listed, is not.
	h2 := newMCPHarnessWith(t, loginPolicy, func(o *api.Options) {
		loginOptions(o)
		o.NetGuard = w.guard()
	})
	h2.want(h2.do("POST", "/api/targets", adminKey, map[string]any{"name": "notes", "kind": "mcp", "url": w.at("mcp.public.example", "/mcp")}, &tgt), 201)
	var out map[string]any
	resp := h2.do("POST", fmt.Sprintf("/api/targets/%d/oauth/start", int(tgt["id"].(float64))), adminKey, nil, &out)
	if resp.StatusCode != 502 || !strings.Contains(fmt.Sprint(out["error"]), "as.internal.example resolves to 10.0.0.9, a private address") {
		t.Fatalf("an unlisted private authorization server: %d %v", resp.StatusCode, out)
	}
}

// TestOAuthClientWithAKeyHoldsNoSecret: an upstream's client-credentials
// client that authenticates with PAMvMCP's client key (private_key_jwt). The
// credential is created without a secret and the vault holds none; each mint
// presents an assertion signed for that authorization server alone, which
// checks it against the key set PAMvMCP publishes; a client addressed to
// another issuer mints nothing.
func TestOAuthClientWithAKeyHoldsNoSecret(t *testing.T) {
	as := oauthtest.Start(t)
	up := mcptest.Start(t, "the-static-bearer-is-not-accepted", mcptest.Tool{Name: "query", Description: "search the notes", Schema: querySchema})
	up.Protect(as.Guard(up.URL), as.ResourceMetadata(up.URL))
	h := newMCPHarnessWith(t, loginPolicy, loginOptions)
	as.AddKeyClient("pam-gateway", loginPublicURL+clientkey.JWKSPath)
	as.Reach(loginPublicURL, h.srv.URL)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "notes", "kind": "mcp", "url": up.URL}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	creds := fmt.Sprintf("/api/targets/%d/credentials", tid)
	keyed := func(over map[string]any) map[string]any {
		body := map[string]any{"kind": "oauth_client", "token_url": as.URL + "/token", "client_id": "pam-gateway", "auth": "private_key_jwt", "issuer": as.URL}
		for k, v := range over {
			if v == nil {
				delete(body, k)
				continue
			}
			body[k] = v
		}
		return body
	}
	for why, body := range map[string]map[string]any{
		"a secret beside the key":       keyed(map[string]any{"secret": "a-client-secret-0123456789"}),
		"no issuer":                     keyed(map[string]any{"issuer": nil}),
		"an issuer that is not a URL":   keyed(map[string]any{"issuer": "the-idp"}),
		"an issuer of another scheme":   keyed(map[string]any{"issuer": "ftp://idp.example"}),
		"a method PAMvMCP does not use": keyed(map[string]any{"auth": "client_secret_post", "secret": "a-client-secret-0123456789"}),
		"auth on a bearer":              {"kind": "bearer", "auth": "private_key_jwt", "issuer": as.URL},
		"auth alone on a bearer":        {"kind": "bearer", "auth": "private_key_jwt", "secret": "a-bearer-token-0123456789"},
		"another method, and a secret":  {"kind": "oauth_client", "token_url": as.URL + "/token", "client_id": "pam-gateway", "auth": "client_secret_post", "secret": "a-client-secret-0123456789"},
		"an issuer on a secret client":  {"kind": "oauth_client", "token_url": as.URL + "/token", "client_id": "pam-gateway", "secret": "a-client-secret-0123456789", "issuer": as.URL},
		"no secret and no key":          {"kind": "oauth_client", "token_url": as.URL + "/token", "client_id": "pam-gateway"},
	} {
		if resp := h.do("POST", creds, adminKey, body, nil); resp.StatusCode != 400 {
			t.Fatalf("%s: %d, want 400", why, resp.StatusCode)
		}
	}

	// Addressed to another issuer, the assertion is not for this server: no
	// token, and the call fails saying the mint did.
	var wrong map[string]any
	h.want(h.do("POST", creds, adminKey, keyed(map[string]any{"issuer": as.URL + "/another"}), &wrong), 201)
	if resp := h.do("POST", fmt.Sprintf("/api/targets/%d/pin", tid), adminKey, nil, nil); resp.StatusCode == 200 {
		t.Fatal("a client addressed to another issuer pinned the upstream's tools")
	}
	h.want(h.do("DELETE", fmt.Sprintf("/api/credentials/%d", int(wrong["id"].(float64))), adminKey, nil, nil), 204)

	var cred map[string]any
	h.want(h.do("POST", creds, adminKey, keyed(nil), &cred), 201)
	if cred["client_auth"] != "private_key_jwt" || cred["auth_issuer"] != as.URL || cred["client_id"] != "pam-gateway" {
		t.Fatalf("the credential: %v", cred)
	}
	credID := int64(cred["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/pin", tid), adminKey, nil, nil), 200)
	if res := call(h, h.botKey, "notes__query", map[string]any{"sql": "select 1"}); res["status"] != "executed" {
		t.Fatalf("a call through the key-authenticated client: %v", res)
	}

	// What the token endpoint saw: the client's own grant, by an assertion
	// under a named key, and never a secret.
	var minted, kids int
	for _, req := range as.Requests() {
		if req.Auth != "private_key_jwt" || req.Grant != "client_credentials" || req.ClientID != "pam-gateway" {
			t.Fatalf("a token request that is not the keyed client's: %+v", req)
		}
		if req.OK {
			minted++
			if req.Kid != "" {
				kids++
			}
		}
	}
	if minted == 0 || kids != minted {
		t.Fatalf("%d tokens minted, %d by a named key: %+v", minted, kids, as.Requests())
	}
	// The vault holds no client secret for the row, and the record says how
	// the client authenticates.
	c, err := h.st.GetCredential(t.Context(), credID)
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := h.vault.Decrypt(t.Context(), c.SecretEnc, store.CredentialAAD(c.TargetID, c.ID)); err != nil || plain != "" {
		t.Fatalf("the sealed half of a keyed client: %q %v", plain, err)
	}
	if n := countTrail(t, h.st, "admin", "credential.create", fmt.Sprintf(`cred:%d user: kind:oauth_client token_url:"%s/token" client_id:"pam-gateway" auth:private_key_jwt issuer:"%s"`, credID, as.URL, as.URL)); n != 1 {
		t.Fatalf("%d credential.create rows saying how the client authenticates", n)
	}
	// A client with a secret is created and recorded as it always was.
	h.want(h.do("DELETE", fmt.Sprintf("/api/credentials/%d", credID), adminKey, nil, nil), 204)
	var plainCred map[string]any
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "oauth_client", "token_url": as.URL + "/token", "client_id": "other", "secret": "a-client-secret-0123456789"}, &plainCred), 201)
	if _, has := plainCred["client_auth"]; has || trailCount(t, h, "credential.create", "auth:") != 2 {
		t.Fatalf("a client with a secret: %v", plainCred)
	}
}
