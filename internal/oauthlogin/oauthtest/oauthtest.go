// Package oauthtest runs an in-process OAuth 2.1 authorization server for
// tests (Phase 48): metadata (RFC 8414), dynamic client registration (RFC
// 7591), an authorization endpoint a test "consents" at as a named account,
// a token endpoint that holds an authorization code to its PKCE verifier,
// its client, its redirect URI and its resource, refresh tokens that rotate
// and are revoked as a family when a spent one is presented again, and
// revocation (RFC 7009). A protected resource in the same test admits only
// access tokens this server minted for it that are still live, so a call that
// gets through proves the whole chain. Imported only by _test.go files.
package oauthtest

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// TokenRequest is one request the token endpoint received.
type TokenRequest struct {
	Grant    string // authorization_code | refresh_token
	ClientID string
	Auth     string // basic | post | none: how the client authenticated
	Resource string
	OK       bool
}

type client struct {
	secret    string
	method    string
	redirects []string
}

// grant is one consent: an account that let a client act on a resource.
type grant struct {
	account, clientID, resource, scope string
	revoked                            bool
}

type code struct {
	g           *grant
	redirectURI string
	challenge   string
}

type accessToken struct {
	g       *grant
	expires time.Time
}

// Server is the running authorization server. Its knobs are fields a test
// sets before the flow it wants to bend.
type Server struct {
	// URL is the issuer.
	URL string

	mu sync.Mutex
	// AccessTTL is how long an access token lives (default one hour).
	AccessTTL time.Duration
	// Rotate makes every refresh answer a new refresh token and end the one
	// presented (on by default: the strict behaviour is the one to survive).
	Rotate bool
	// NoPKCE drops code_challenge_methods_supported from the metadata; NoRefresh
	// issues no refresh token; NoRegistration and NoRevocation drop those
	// endpoints; PublicOnly registers every client without a secret;
	// PostOnly lists client_secret_post as the only method with a secret.
	NoPKCE, NoRefresh, NoRegistration, NoRevocation, PublicOnly, PostOnly bool
	// WrongIssuer makes the metadata claim another issuer.
	WrongIssuer bool
	// TokenDelay makes the token endpoint take that long to answer (SetTokenDelay).
	tokenDelay time.Duration

	clients       map[string]*client
	codes         map[string]*code
	access        map[string]*accessToken
	refresh       map[string]*grant
	spent         map[string]*grant // refresh tokens already rotated away
	requests      []TokenRequest
	registrations int
	revocations   int
	seq           int
}

// Start serves the authorization server on a loopback httptest server.
func Start(t *testing.T) *Server {
	t.Helper()
	s := &Server{AccessTTL: time.Hour, Rotate: true, clients: map[string]*client{}, codes: map[string]*code{},
		access: map[string]*accessToken{}, refresh: map[string]*grant{}, spent: map[string]*grant{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.metadata)
	mux.HandleFunc("POST /register", s.register)
	mux.HandleFunc("GET /authorize", s.authorize)
	mux.HandleFunc("POST /token", s.token)
	mux.HandleFunc("POST /revoke", s.revoke)
	h := httptest.NewServer(mux)
	t.Cleanup(h.Close)
	s.URL = h.URL
	return s
}

func random() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

func (s *Server) metadata(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	md := map[string]any{
		"issuer": s.URL, "authorization_endpoint": s.URL + "/authorize", "token_endpoint": s.URL + "/token",
		"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
	}
	if s.WrongIssuer {
		md["issuer"] = "https://another-issuer.example"
	}
	if !s.NoPKCE {
		md["code_challenge_methods_supported"] = []string{"S256"}
	}
	if !s.NoRegistration {
		md["registration_endpoint"] = s.URL + "/register"
	}
	if !s.NoRevocation {
		md["revocation_endpoint"] = s.URL + "/revoke"
	}
	if s.PostOnly {
		md["token_endpoint_auth_methods_supported"] = []string{"client_secret_post", "none"}
	}
	writeJSON(w, http.StatusOK, md)
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Redirects []string `json:"redirect_uris"`
		Method    string   `json:"token_endpoint_auth_method"`
		Grants    []string `json:"grant_types"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.Redirects) == 0 {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "redirect_uris is required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.NoRegistration {
		http.NotFound(w, r)
		return
	}
	s.seq++
	s.registrations++
	id := "dyn-" + strings.Repeat("0", 3-len(itoa(s.seq))) + itoa(s.seq)
	c := &client{redirects: in.Redirects, method: in.Method}
	out := map[string]any{"client_id": id, "redirect_uris": in.Redirects, "grant_types": in.Grants}
	if s.PublicOnly || in.Method == "none" {
		c.method = "none"
	} else {
		if c.method != "client_secret_post" {
			c.method = "client_secret_basic"
		}
		c.secret = "dyn-secret-" + random()
		out["client_secret"] = c.secret
	}
	out["token_endpoint_auth_method"] = c.method
	s.clients[id] = c
	writeJSON(w, http.StatusCreated, out)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// AddClient registers a client by hand, as an administrator would at a server
// with no dynamic registration. An empty secret makes it a public client.
func (s *Server) AddClient(id, secret string, redirects ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := &client{secret: secret, method: "client_secret_basic", redirects: redirects}
	if secret == "" {
		c.method = "none"
	} else if s.PostOnly {
		c.method = "client_secret_post"
	}
	s.clients[id] = c
}

// authorize is the consent screen with the human replaced by two headers: the
// account consenting (X-Account) and whether it refuses (X-Deny).
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[q.Get("client_id")]
	redirect := q.Get("redirect_uri")
	registered := false
	if ok {
		for _, u := range c.redirects {
			registered = registered || u == redirect
		}
	}
	if !ok || !registered {
		// Never redirect to a URI the client did not register.
		http.Error(w, "unknown client or redirect_uri", http.StatusBadRequest)
		return
	}
	back, _ := url.Parse(redirect)
	out := back.Query()
	out.Set("state", q.Get("state"))
	// Both redirects below go to redirect, which was just checked against the
	// URIs this client registered: sending the browser there is what an
	// authorization endpoint is for, and it goes nowhere else.
	fail := func(code string) {
		out.Set("error", code)
		back.RawQuery = out.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound) // #nosec G710 -- the client's registered redirect_uri, checked above
	}
	switch {
	case q.Get("response_type") != "code":
		fail("unsupported_response_type")
		return
	case q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256":
		fail("invalid_request")
		return
	case r.Header.Get("X-Deny") != "" || r.Header.Get("X-Account") == "":
		fail("access_denied")
		return
	}
	value := "code-" + random()
	s.codes[value] = &code{redirectURI: redirect, challenge: q.Get("code_challenge"),
		g: &grant{account: r.Header.Get("X-Account"), clientID: q.Get("client_id"), resource: q.Get("resource"), scope: q.Get("scope")}}
	out.Set("code", value)
	back.RawQuery = out.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound) // #nosec G710 -- the client's registered redirect_uri, checked above
}

// Consent plays the human at the authorization URL as the named account and
// returns where the server sends the browser: PAMvMCP's callback, with the
// code. The test then requests that URL as the browser would.
func (s *Server) Consent(t *testing.T, authorizationURL, account string) string {
	t.Helper()
	return s.visit(t, authorizationURL, map[string]string{"X-Account": account})
}

// Deny plays a human who refuses.
func (s *Server) Deny(t *testing.T, authorizationURL string) string {
	t.Helper()
	return s.visit(t, authorizationURL, map[string]string{"X-Account": "nobody", "X-Deny": "1"})
}

func (s *Server) visit(t *testing.T, authorizationURL string, headers map[string]string) string {
	t.Helper()
	if !strings.HasPrefix(authorizationURL, s.URL+"/authorize?") {
		t.Fatalf("the authorization URL is not this server's: %s", authorizationURL)
	}
	req, _ := http.NewRequest(http.MethodGet, authorizationURL, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("the authorization endpoint answered %d, not a redirect", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

// authenticate checks the client at the token or revocation endpoint and
// says how it authenticated.
func (s *Server) authenticate(r *http.Request) (id, how string, ok bool) {
	if user, pass, basic := r.BasicAuth(); basic {
		id, _ = url.QueryUnescape(user)
		secret, _ := url.QueryUnescape(pass)
		c, known := s.clients[id]
		return id, "basic", known && c.method == "client_secret_basic" && subtle.ConstantTimeCompare([]byte(c.secret), []byte(secret)) == 1
	}
	id = r.PostFormValue("client_id")
	c, known := s.clients[id]
	if secret := r.PostFormValue("client_secret"); secret != "" {
		return id, "post", known && c.method == "client_secret_post" && subtle.ConstantTimeCompare([]byte(c.secret), []byte(secret)) == 1
	}
	return id, "none", known && c.method == "none"
}

// SetTokenDelay makes every token request take d before it is answered: a
// slow authorization server.
func (s *Server) SetTokenDelay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenDelay = d
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	s.mu.Lock()
	delay := s.tokenDelay
	s.mu.Unlock()
	time.Sleep(delay)
	s.mu.Lock()
	defer s.mu.Unlock()
	id, how, ok := s.authenticate(r)
	rec := TokenRequest{Grant: r.PostFormValue("grant_type"), ClientID: id, Auth: how, Resource: r.PostFormValue("resource")}
	defer func() { s.requests = append(s.requests, rec) }()
	if !ok {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	var g *grant
	switch rec.Grant {
	case "authorization_code":
		c, known := s.codes[r.PostFormValue("code")]
		delete(s.codes, r.PostFormValue("code")) // a code is presented once, whatever follows
		sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
		switch {
		case !known:
			oauthError(w, http.StatusBadRequest, "invalid_grant", "unknown or used code")
			return
		case c.g.clientID != id || c.redirectURI != r.PostFormValue("redirect_uri"):
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the code was issued to another client or redirect_uri")
			return
		case base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge:
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the code_verifier does not match the challenge")
			return
		case c.g.resource != rec.Resource:
			oauthError(w, http.StatusBadRequest, "invalid_target", "the resource differs from the one consented to")
			return
		}
		g = c.g
	case "refresh_token":
		presented := r.PostFormValue("refresh_token")
		if old, was := s.spent[presented]; was {
			// A rotated token presented again: someone holds a copy. The whole
			// consent ends, as a strict server ends it.
			old.revoked = true
			oauthError(w, http.StatusBadRequest, "invalid_grant", "refresh token reuse detected; the grant is revoked")
			return
		}
		live, known := s.refresh[presented]
		switch {
		case !known || live.revoked:
			oauthError(w, http.StatusBadRequest, "invalid_grant", "unknown or revoked refresh token")
			return
		case live.clientID != id:
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the refresh token was issued to another client")
			return
		case rec.Resource != "" && rec.Resource != live.resource:
			oauthError(w, http.StatusBadRequest, "invalid_target", "the resource differs from the one consented to")
			return
		}
		g = live
		if s.Rotate {
			delete(s.refresh, presented)
			s.spent[presented] = live
		}
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", rec.Grant)
		return
	}
	rec.OK = true
	out := map[string]any{"token_type": "Bearer", "expires_in": int(s.AccessTTL / time.Second), "scope": g.scope}
	at := "at-" + random()
	s.access[at] = &accessToken{g: g, expires: time.Now().Add(s.AccessTTL)}
	out["access_token"] = at
	if !s.NoRefresh && (rec.Grant == "authorization_code" || s.Rotate) {
		rt := "rt-" + random()
		s.refresh[rt] = g
		out["refresh_token"] = rt
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.NoRevocation {
		http.NotFound(w, r)
		return
	}
	id, _, ok := s.authenticate(r)
	if !ok {
		oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
		return
	}
	s.revocations++
	if g, known := s.refresh[r.PostFormValue("token")]; known && g.clientID == id {
		g.revoked = true
	}
	w.WriteHeader(http.StatusOK) // RFC 7009: 200 whether or not the token was known
}

// Guard is the protected resource's side: it admits `Bearer <token>` only for
// an access token this server minted for that resource, live and not revoked.
func (s *Server) Guard(resource string) func(authorization string) bool {
	return func(authorization string) bool {
		tok, ok := strings.CutPrefix(authorization, "Bearer ")
		if !ok {
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		at, known := s.access[tok]
		return known && !at.g.revoked && time.Now().Before(at.expires) && at.g.resource == resource
	}
}

// Account is the account a live access token acts for, "" for a token this
// server does not hold live: how a test tells whose connection a call used.
func (s *Server) Account(authorization string) string {
	tok := strings.TrimPrefix(authorization, "Bearer ")
	s.mu.Lock()
	defer s.mu.Unlock()
	if at, ok := s.access[tok]; ok && !at.g.revoked && time.Now().Before(at.expires) {
		return at.g.account
	}
	return ""
}

// ResourceMetadata is the RFC 9728 document of a resource this server is the
// authorization server of.
func (s *Server) ResourceMetadata(resource string, scopes ...string) []byte {
	md := map[string]any{"resource": resource, "authorization_servers": []string{s.URL}}
	if len(scopes) > 0 {
		md["scopes_supported"] = scopes
	}
	raw, _ := json.Marshal(md)
	return raw
}

// ExpireAccess ends every access token now, so the next call must refresh.
func (s *Server) ExpireAccess() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, at := range s.access {
		at.expires = time.Now().Add(-time.Second)
	}
}

// RevokeAccount ends every consent of an account, as the account's owner
// would from the server's own settings page.
func (s *Server) RevokeAccount(account string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.refresh {
		if g.account == account {
			g.revoked = true
		}
	}
	for _, at := range s.access {
		if at.g.account == account {
			at.g.revoked = true
		}
	}
}

// Requests is every request the token endpoint received, in order.
func (s *Server) Requests() []TokenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]TokenRequest(nil), s.requests...)
}

// Registrations and Revocations count the requests those endpoints served.
func (s *Server) Registrations() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registrations
}

func (s *Server) Revocations() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revocations
}

// LiveRefresh counts refresh tokens that would still be honoured.
func (s *Server) LiveRefresh() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, g := range s.refresh {
		if !g.revoked {
			n++
		}
	}
	return n
}

// Holds reports whether value is a secret this server has issued and still
// knows: a client secret, a code, an access token or a refresh token, live
// or spent. A test uses it to prove none of them is in a record.
func (s *Server) Holds(value string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.access[value]; ok {
		return true
	}
	if _, ok := s.refresh[value]; ok {
		return true
	}
	if _, ok := s.spent[value]; ok {
		return true
	}
	for _, c := range s.clients {
		if c.secret != "" && c.secret == value {
			return true
		}
	}
	return false
}

// Secrets lists every secret the server has issued that is still on record.
func (s *Server) Secrets() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for v := range s.access {
		out = append(out, v)
	}
	for v := range s.refresh {
		out = append(out, v)
	}
	for v := range s.spent {
		out = append(out, v)
	}
	for _, c := range s.clients {
		if c.secret != "" {
			out = append(out, c.secret)
		}
	}
	return out
}
