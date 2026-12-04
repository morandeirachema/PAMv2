package oauthlogin_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/netguard"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthcc"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthlogin"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthlogin/oauthtest"
)

// resource is a protected resource that admits nobody: it answers 401, and
// tells or does not tell where its metadata is.
type resource struct {
	*httptest.Server
	challenge string            // the WWW-Authenticate of its 401 ("" = none)
	docs      map[string][]byte // path -> metadata document
	probes    []string          // "METHOD path" of each unauthenticated request
}

func newResource(t *testing.T) *resource {
	t.Helper()
	r := &resource{docs: map[string][]byte{}}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if doc, ok := r.docs[req.URL.Path]; ok && req.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(doc)
			return
		}
		if strings.HasPrefix(req.URL.Path, "/.well-known/") {
			http.NotFound(w, req)
			return
		}
		r.probes = append(r.probes, req.Method+" "+req.URL.Path)
		if r.challenge != "" {
			w.Header().Set("WWW-Authenticate", r.challenge)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(r.Close)
	return r
}

var loopback = oauthcc.Config{AllowHTTP: true}

// TestDiscover: the authorization server of a protected resource is found from
// what its 401 names, or from the well-known paths when it names nothing; and
// every document is held to what was asked: the resource, the issuer, PKCE.
func TestDiscover(t *testing.T) {
	// Every server here is on loopback: the fetches are made for a target
	// that is too, so the guard lets them be reached (Phase 63).
	ctx := netguard.WithHome(context.Background(), "http://127.0.0.1/")
	as := oauthtest.Start(t)
	f := oauthlogin.New(loopback)

	// An MCP endpoint is asked with an unauthenticated initialize; its 401 names
	// the metadata, absolutely or relative to itself.
	res := newResource(t)
	mcpURL := res.URL + "/mcp"
	res.docs["/meta/prm.json"] = as.ResourceMetadata(mcpURL, "read", "write")
	for _, challenge := range []string{
		`Bearer realm="x", resource_metadata="` + res.URL + `/meta/prm.json"`,
		`Bearer error="invalid_token", resource_metadata=/meta/prm.json, scope="read"`,
		`Basic realm="y", Bearer RESOURCE_METADATA = "/meta/prm.json"`,
	} {
		res.challenge, res.probes = challenge, nil
		srv, err := f.Discover(ctx, mcpURL, true, "")
		if err != nil {
			t.Fatalf("%s: %v", challenge, err)
		}
		if srv.Issuer != as.URL || srv.Resource != mcpURL || srv.AuthorizeURL != as.URL+"/authorize" || srv.TokenURL != as.URL+"/token" ||
			srv.RegisterURL != as.URL+"/register" || srv.RevokeURL != as.URL+"/revoke" || strings.Join(srv.Scopes, " ") != "read write" {
			t.Fatalf("%s: %+v", challenge, srv)
		}
		if strings.Join(res.probes, "|") != "POST /mcp" {
			t.Fatalf("the resource was probed with %v", res.probes)
		}
	}
	// An API is asked with a GET.
	res.probes = nil
	if _, err := f.Discover(ctx, mcpURL, false, ""); err != nil || strings.Join(res.probes, "|") != "GET /mcp" {
		t.Fatalf("an http resource: %v, probed %v", err, res.probes)
	}

	// A resource whose 401 names nothing: the well-known path with its own path
	// inserted, then the root form; a document for the API covers a path under it.
	quiet := newResource(t)
	quiet.docs["/.well-known/oauth-protected-resource/v1/items"] = as.ResourceMetadata(quiet.URL + "/v1/items")
	if srv, err := f.Discover(ctx, quiet.URL+"/v1/items", false, ""); err != nil || srv.Resource != quiet.URL+"/v1/items" {
		t.Fatalf("the path-inserted well-known: %+v %v", srv, err)
	}
	root := newResource(t)
	root.docs["/.well-known/oauth-protected-resource"] = as.ResourceMetadata(root.URL)
	if srv, err := f.Discover(ctx, root.URL+"/v1/items", false, ""); err != nil || srv.Resource != root.URL {
		t.Fatalf("the root well-known, for a path under the resource: %+v %v", srv, err)
	}

	// What is refused, and why.
	other := newResource(t)
	for why, c := range map[string]struct {
		doc  string
		want string
		says string
	}{
		"a document for another origin":       {`{"resource":"https://elsewhere.example/mcp","authorization_servers":["` + as.URL + `"]}`, "", "not for"},
		"a document for a sibling path":       {`{"resource":"` + other.URL + `/mcp-admin","authorization_servers":["` + as.URL + `"]}`, "", "not for"},
		"a document for a longer path":        {`{"resource":"` + other.URL + `/mcp/v2","authorization_servers":["` + as.URL + `"]}`, "", "not for"},
		"a document naming no server":         {`{"resource":"` + other.URL + `/mcp","authorization_servers":[]}`, "", "names 0 authorization servers"},
		"several servers and none chosen":     {`{"resource":"` + other.URL + `/mcp","authorization_servers":["` + as.URL + `","https://second.example"]}`, "", "several authorization servers"},
		"a server the resource does not list": {`{"resource":"` + other.URL + `/mcp","authorization_servers":["` + as.URL + `"]}`, "https://second.example", "is not an authorization server of this resource"},
		"a plaintext server":                  {`{"resource":"` + other.URL + `/mcp","authorization_servers":["ftp://as.example"]}`, "", "scheme"},
		"not JSON":                            {`<html>`, "", "no protected-resource metadata"},
	} {
		other.docs["/.well-known/oauth-protected-resource/mcp"] = []byte(c.doc)
		if _, err := f.Discover(ctx, other.URL+"/mcp", true, c.want); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want a refusal saying %q", why, err, c.says)
		}
	}
	two := `{"resource":"` + other.URL + `/mcp","authorization_servers":["https://second.example","` + as.URL + `"]}`
	other.docs["/.well-known/oauth-protected-resource/mcp"] = []byte(two)
	if _, err := f.Discover(ctx, other.URL+"/mcp", true, ""); !errors.Is(err, oauthlogin.ErrSeveralServers) {
		t.Fatalf("several servers: %v", err)
	}
	if srv, err := f.Discover(ctx, other.URL+"/mcp", true, as.URL); err != nil || srv.Issuer != as.URL {
		t.Fatalf("several servers, one chosen: %+v %v", srv, err)
	}

	// The authorization server's own document: another issuer's, or no PKCE.
	res.challenge = `Bearer resource_metadata="/meta/prm.json"`
	as.WrongIssuer = true
	if _, err := f.Discover(ctx, mcpURL, true, ""); err == nil || !strings.Contains(err.Error(), "is for issuer") {
		t.Fatalf("a document claiming another issuer: %v", err)
	}
	as.WrongIssuer, as.NoPKCE = false, true
	if _, err := f.Discover(ctx, mcpURL, true, ""); err == nil || !strings.Contains(err.Error(), "PKCE S256") {
		t.Fatalf("a server without PKCE: %v", err)
	}
	as.NoPKCE = false

	// Plaintext is refused unless it was allowed on purpose, before any request.
	res.probes = nil
	if _, err := oauthlogin.New(oauthcc.Config{}).Discover(ctx, mcpURL, true, ""); err == nil || !strings.Contains(err.Error(), "plaintext http://") || len(res.probes) != 0 {
		t.Fatalf("plaintext: %v, probes %v", err, res.probes)
	}
	for _, bad := range []string{"", "mcp", "https://user:pw@host/mcp", "https://host/mcp#frag", "gopher://host/"} {
		if _, err := f.Discover(ctx, bad, true, ""); err == nil {
			t.Errorf("a target url %q was accepted", bad)
		}
	}
}

// TestRegisterAndTokens: registration asks for the strongest method the
// server lists; the code is exchanged only with its verifier, redirect URI
// and resource; refresh tokens rotate and a spent one ends the consent;
// revocation ends it too; and no error carries a code, a verifier, a token or
// a secret.
func TestRegisterAndTokens(t *testing.T) {
	// Every server here is on loopback: the fetches are made for a target
	// that is too, so the guard lets them be reached (Phase 63).
	ctx := netguard.WithHome(context.Background(), "http://127.0.0.1/")
	const redirect = "https://pam.example.test/api/oauth/callback"
	as := oauthtest.Start(t)
	res := newResource(t)
	resURL := res.URL + "/mcp"
	res.docs["/.well-known/oauth-protected-resource/mcp"] = as.ResourceMetadata(resURL)
	f, m := oauthlogin.New(loopback), oauthcc.New(loopback)
	srv, err := f.Discover(ctx, resURL, true, "")
	if err != nil {
		t.Fatal(err)
	}

	c, err := f.Register(ctx, srv, redirect, "PAMvMCP")
	if err != nil || c.ID == "" || c.Secret == "" || c.Method != oauthcc.AuthBasic || as.Registrations() != 1 {
		t.Fatalf("a confidential registration: %+v %v", c, err)
	}
	as.PostOnly = true
	srvPost, _ := f.Discover(ctx, resURL, true, "")
	if cp, err := f.Register(ctx, srvPost, redirect, "PAMvMCP"); err != nil || cp.Method != oauthcc.AuthPost || cp.Secret == "" {
		t.Fatalf("a server that takes the secret in the form: %+v %v", cp, err)
	}
	as.PostOnly, as.PublicOnly = false, true
	pub, err := f.Register(ctx, srv, redirect, "PAMvMCP")
	if err != nil || pub.Secret != "" || pub.Method != oauthcc.AuthNone {
		t.Fatalf("a public registration: %+v %v", pub, err)
	}
	as.PublicOnly, as.NoRegistration = false, true
	noReg, _ := f.Discover(ctx, resURL, true, "")
	if _, err := f.Register(ctx, noReg, redirect, "PAMvMCP"); err == nil || !strings.Contains(err.Error(), "supply the client id") {
		t.Fatalf("a server without registration: %v", err)
	}
	as.NoRegistration = false
	for supported, want := range map[string]string{"": oauthcc.AuthBasic, "client_secret_basic,none": oauthcc.AuthBasic, "client_secret_post,none": oauthcc.AuthPost, "private_key_jwt": oauthcc.AuthNone} {
		var list []string
		if supported != "" {
			list = strings.Split(supported, ",")
		}
		if got := oauthlogin.PreferredMethod(list, true); got != want {
			t.Errorf("methods %q: %s, want %s", supported, got, want)
		}
		if got := oauthlogin.PreferredMethod(list, false); got != oauthcc.AuthNone {
			t.Errorf("methods %q without a secret: %s", supported, got)
		}
	}

	// The request a human consents to.
	verifier := oauthlogin.NewVerifier()
	if len(verifier) != 43 || oauthlogin.NewVerifier() == verifier || len(oauthlogin.Challenge(verifier)) != 43 {
		t.Fatalf("verifier %q", verifier)
	}
	authURL, err := oauthlogin.AuthorizationURL(srv, c.ID, redirect, "state-1", oauthlogin.Challenge(verifier), "read write")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != c.ID || q.Get("redirect_uri") != redirect || q.Get("state") != "state-1" ||
		q.Get("code_challenge") != oauthlogin.Challenge(verifier) || q.Get("code_challenge_method") != "S256" || q.Get("scope") != "read write" || q.Get("resource") != resURL {
		t.Fatalf("the authorization request: %v", q)
	}
	codeOf := func(account string) string {
		t.Helper()
		back, _ := url.Parse(as.Consent(t, authURL, account))
		if back.Query().Get("state") != "state-1" || back.Query().Get("code") == "" || !strings.HasPrefix(back.String(), redirect+"?") {
			t.Fatalf("the redirect: %s", back)
		}
		return back.Query().Get("code")
	}
	if back, _ := url.Parse(as.Deny(t, authURL)); back.Query().Get("error") != "access_denied" || back.Query().Get("code") != "" {
		t.Fatalf("a refused consent: %s", back)
	}

	// The exchange is held to the verifier, the redirect URI and the resource.
	clean := func(err error, secrets ...string) {
		t.Helper()
		for _, s := range append(secrets, c.Secret, verifier) {
			if s != "" && strings.Contains(err.Error(), s) {
				t.Fatalf("an error carries a secret: %v", err)
			}
		}
	}
	code := codeOf("alice")
	if _, err := m.Exchange(ctx, "k", srv.TokenURL, c, code, oauthlogin.NewVerifier(), redirect, srv.Resource); !errors.Is(err, oauthcc.ErrInvalidGrant) {
		t.Fatalf("another verifier: %v", err)
	} else {
		clean(err, code)
	}
	if _, err := m.Exchange(ctx, "k", srv.TokenURL, c, code, verifier, redirect, srv.Resource); !errors.Is(err, oauthcc.ErrInvalidGrant) {
		t.Fatalf("a code already presented: %v", err)
	}
	code = codeOf("alice")
	if _, err := m.Exchange(ctx, "k", srv.TokenURL, c, code, verifier, redirect, "https://elsewhere.example/mcp"); err == nil || !strings.Contains(err.Error(), "invalid_target") {
		t.Fatalf("another resource: %v", err)
	}
	wrong := oauthcc.Client{ID: c.ID, Secret: "not-the-secret-0000", Method: oauthcc.AuthBasic}
	if _, err := m.Exchange(ctx, "k", srv.TokenURL, wrong, codeOf("alice"), verifier, redirect, srv.Resource); err == nil || strings.Contains(err.Error(), "not-the-secret-0000") {
		t.Fatalf("a wrong client secret: %v", err)
	}
	if _, ok := m.Cached("k"); ok {
		t.Fatal("a refused exchange left a token cached")
	}
	tok, err := m.Exchange(ctx, "k", srv.TokenURL, c, codeOf("alice"), verifier, redirect, srv.Resource)
	if err != nil || tok.Access == "" || tok.Refresh == "" || tok.Scope != "read write" || as.Account("Bearer "+tok.Access) != "alice" || !as.Guard(resURL)("Bearer "+tok.Access) {
		t.Fatalf("the exchange: %+v %v", tok, err)
	}
	if as.Guard("https://elsewhere.example/mcp")("Bearer " + tok.Access) {
		t.Fatal("a token for one resource was admitted at another")
	}
	if cached, ok := m.Cached("k"); !ok || cached != tok.Access {
		t.Fatal("the first access token is not cached")
	}

	// Refresh: a new access token, and the next refresh token; the spent one,
	// presented again, ends the consent for everything issued from it.
	next, err := m.Refresh(ctx, "k", srv.TokenURL, c, tok.Refresh, "", srv.Resource)
	if err != nil || next.Access == tok.Access || next.Refresh == "" || next.Refresh == tok.Refresh || as.Account("Bearer "+next.Access) != "alice" {
		t.Fatalf("the refresh: %+v %v", next, err)
	}
	if _, err := m.Refresh(ctx, "k", srv.TokenURL, c, tok.Refresh, "", srv.Resource); !errors.Is(err, oauthcc.ErrInvalidGrant) {
		t.Fatalf("a spent refresh token: %v", err)
	} else {
		clean(err, tok.Refresh)
	}
	if _, err := m.Refresh(ctx, "k", srv.TokenURL, c, next.Refresh, "", srv.Resource); !errors.Is(err, oauthcc.ErrInvalidGrant) || as.Guard(resURL)("Bearer "+next.Access) {
		t.Fatalf("the consent after a reuse: %v", err)
	}
	if _, err := m.Refresh(ctx, "k", srv.TokenURL, c, "", "", srv.Resource); err == nil {
		t.Fatal("an empty refresh token was sent")
	}

	// A server that does not rotate keeps the token it was shown.
	as.Rotate = false
	tok, err = m.Exchange(ctx, "k2", srv.TokenURL, c, codeOf("bob"), verifier, redirect, srv.Resource)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if again, err := m.Refresh(ctx, "k2", srv.TokenURL, c, tok.Refresh, "", srv.Resource); err != nil || again.Refresh != "" || again.Access == "" {
			t.Fatalf("refresh %d at a server that does not rotate: %+v %v", i, again, err)
		}
	}
	// Revocation ends it at the server; revoking again is still a 200.
	for i := 0; i < 2; i++ {
		if err := m.Revoke(ctx, srv.RevokeURL, c, tok.Refresh); err != nil {
			t.Fatalf("revocation %d: %v", i, err)
		}
	}
	if _, err := m.Refresh(ctx, "k2", srv.TokenURL, c, tok.Refresh, "", srv.Resource); !errors.Is(err, oauthcc.ErrInvalidGrant) || as.Revocations() != 2 {
		t.Fatalf("after revocation: %v (%d revocations)", err, as.Revocations())
	}
	if err := m.Revoke(ctx, srv.RevokeURL, wrong, tok.Refresh); err == nil || strings.Contains(err.Error(), tok.Refresh) || strings.Contains(err.Error(), "not-the-secret-0000") {
		t.Fatalf("a revocation by a stranger: %v", err)
	}

	// Each method reaches the endpoint the way it was registered.
	as.Rotate = true
	as.AddClient("by-hand", "", redirect)
	hand := oauthcc.Client{ID: "by-hand", Method: oauthcc.AuthNone}
	handURL, _ := oauthlogin.AuthorizationURL(srv, hand.ID, redirect, "state-1", oauthlogin.Challenge(verifier), "")
	back, _ := url.Parse(as.Consent(t, handURL, "carol"))
	if _, err := m.Exchange(ctx, "k3", srv.TokenURL, hand, back.Query().Get("code"), verifier, redirect, srv.Resource); err != nil {
		t.Fatalf("a public client: %v", err)
	}
	seen := map[string]bool{}
	for _, r := range as.Requests() {
		if r.OK {
			seen[r.Grant+" "+r.Auth] = true
		}
		if r.Grant == "authorization_code" && r.OK && r.Resource != resURL {
			t.Fatalf("an exchange that named resource %q", r.Resource)
		}
	}
	for _, want := range []string{"authorization_code basic", "refresh_token basic", "authorization_code none"} {
		if !seen[want] {
			t.Fatalf("no request %q reached the token endpoint: %v", want, seen)
		}
	}
}

// TestConsentGoesToHTTPSOnly (Phase 63): the authorization endpoint is where
// a human's browser is sent to consent. Plaintext upstreams allowed on
// purpose do not make a plaintext consent acceptable; a development server
// on loopback is the one exception.
func TestConsentGoesToHTTPSOnly(t *testing.T) {
	serve := func(authorize string) string {
		var self string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/.well-known/oauth-protected-resource/mcp":
				_ = json.NewEncoder(w).Encode(map[string]any{"resource": self + "/mcp", "authorization_servers": []string{self}})
			case "/.well-known/oauth-authorization-server":
				_ = json.NewEncoder(w).Encode(map[string]any{"issuer": self, "authorization_endpoint": authorize, "token_endpoint": self + "/token",
					"code_challenge_methods_supported": []string{"S256"}})
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))
		t.Cleanup(srv.Close)
		self = srv.URL
		return srv.URL + "/mcp"
	}
	ctx := netguard.WithHome(context.Background(), "http://127.0.0.1/")
	f := oauthlogin.New(oauthcc.Config{AllowHTTP: true})
	for authorize, ok := range map[string]bool{
		"https://login.example.com/authorize":         true,
		"https://login.example.com:8443/authorize":    true,
		"http://127.0.0.1:9999/authorize":             true,
		"http://localhost:9999/authorize":             true,
		"http://[::1]:9999/authorize":                 true,
		"http://login.example.com/authorize":          false,
		"http://10.0.0.5/authorize":                   false,
		"http://localhost.example.com/authorize":      false,
		"ftp://login.example.com/authorize":           false,
		"javascript:alert(1)":                         false,
		"//login.example.com/authorize":               false,
		"https://user:pw@login.example.com/authorize": false,
		"https://login.example.com/authorize#frag":    false,
		"": false,
	} {
		srv, err := f.Discover(ctx, serve(authorize), true, "")
		switch {
		case ok && (err != nil || srv.AuthorizeURL != authorize):
			t.Errorf("authorization endpoint %q: %v, want it accepted", authorize, err)
		case !ok && (err == nil || !strings.Contains(err.Error(), "authorization_endpoint")):
			t.Errorf("authorization endpoint %q: %v, want it refused", authorize, err)
		}
	}
}
