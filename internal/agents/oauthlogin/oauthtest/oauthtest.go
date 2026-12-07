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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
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
	Grant    string // authorization_code | refresh_token | client_credentials
	ClientID string
	Auth     string // basic | post | none | private_key_jwt: how the client authenticated
	// Kid is the key a private_key_jwt client's assertion named.
	Kid      string
	Resource string
	OK       bool
}

type client struct {
	secret    string
	method    string
	redirects []string
	// jwksURI is where a client of a metadata document publishes its keys.
	jwksURI string
}

// grant is one consent: an account that let a client act on a resource.
type grant struct {
	account, clientID, resource, scope string
	revoked                            bool
	// service is a client's own grant (client_credentials): no account
	// consented and no resource was named; the client is the principal.
	service bool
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
	// MetadataDocuments makes the server take a client_id that is the URL of
	// the client's metadata document (MCP 2026-07-28): it fetches it, holds
	// it to its URL and its redirect URIs, and checks the client's signed
	// assertions (private_key_jwt, ES256) against the key set it names.
	MetadataDocuments bool
	// IssParameter makes the server say every authorization response names
	// its issuer (RFC 9207), and name it.
	IssParameter bool
	// DocumentsWithoutKeys makes a server that takes metadata documents take
	// them only from public clients: no private_key_jwt.
	DocumentsWithoutKeys bool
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
	// documents counts the metadata documents fetched; assertions the jti of
	// every assertion accepted, each once; lastRegistration the body of the
	// last registration request.
	documents        int
	assertions       map[string]bool
	lastRegistration map[string]any
	// reach maps a public address the client's documents are named under to
	// where the test serves them (Reach).
	reach [2]string
}

// Reach makes the server fetch what is named under public (a client's
// metadata document and key set) from actual instead: the address a test
// gives PAMvMCP is not one anything listens on.
func (s *Server) Reach(public, actual string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reach = [2]string{strings.TrimRight(public, "/"), strings.TrimRight(actual, "/")}
}

func (s *Server) reachable(u string) string {
	if s.reach[0] != "" && strings.HasPrefix(u, s.reach[0]+"/") {
		return s.reach[1] + strings.TrimPrefix(u, s.reach[0])
	}
	return u
}

// Start serves the authorization server on a loopback httptest server.
func Start(t *testing.T) *Server {
	t.Helper()
	s := &Server{AccessTTL: time.Hour, Rotate: true, clients: map[string]*client{}, codes: map[string]*code{},
		access: map[string]*accessToken{}, refresh: map[string]*grant{}, spent: map[string]*grant{}, assertions: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.metadata)
	// A tenant: another issuer at a path of this host, sharing its endpoints.
	mux.HandleFunc("GET /.well-known/oauth-authorization-server/{tenant}", s.metadata)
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

func (s *Server) metadata(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	issuer := s.URL
	if tenant := r.PathValue("tenant"); tenant != "" {
		issuer = s.URL + "/" + tenant
	}
	md := map[string]any{
		"issuer": issuer, "authorization_endpoint": s.URL + "/authorize", "token_endpoint": s.URL + "/token",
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
	if s.MetadataDocuments {
		md["client_id_metadata_document_supported"] = true
		if !s.DocumentsWithoutKeys {
			md["token_endpoint_auth_methods_supported"] = append(md["token_endpoint_auth_methods_supported"].([]string), "private_key_jwt")
			md["token_endpoint_auth_signing_alg_values_supported"] = []string{"ES256"}
		}
	}
	if s.IssParameter {
		md["authorization_response_iss_parameter_supported"] = true
	}
	writeJSON(w, http.StatusOK, md)
}

// Tenant is the issuer of a tenant of this server: its own metadata, the
// same endpoints. A client registered for one issuer is another issuer's
// stranger, even at the same token endpoint.
func (s *Server) Tenant(name string) string { return s.URL + "/" + name }

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Redirects []string `json:"redirect_uris"`
		Method    string   `json:"token_endpoint_auth_method"`
		Grants    []string `json:"grant_types"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err := json.Unmarshal(raw, &in); err != nil || len(in.Redirects) == 0 {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata", "redirect_uris is required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastRegistration = map[string]any{}
	_ = json.Unmarshal(raw, &s.lastRegistration)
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

// AddKeyClient registers, by hand, a client that authenticates with a key
// (private_key_jwt): its assertions are checked against the key set at
// jwksURI, fetched as Reach says. It holds no secret here either.
func (s *Server) AddKeyClient(id, jwksURI string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[id] = &client{method: "private_key_jwt", jwksURI: jwksURI}
}

// authorize is the consent screen with the human replaced by two headers: the
// account consenting (X-Account) and whether it refuses (X-Deny).
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, known := s.clients[q.Get("client_id")]; !known && s.MetadataDocuments && isURL(q.Get("client_id")) {
		// A client_id that is a URL is the client's metadata document: fetch
		// it, and know the client by what it says about itself.
		if doc, err := s.fetchDocument(q.Get("client_id")); err == nil {
			s.clients[q.Get("client_id")] = doc
		}
	}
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
	if s.IssParameter {
		out.Set("iss", s.URL) // RFC 9207: on every response, an error's too
	}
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

func isURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

var fetcher = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// fetchDocument reads a client metadata document and holds it to the rules a
// server applies: the document's own client_id is its URL, character for
// character; it names redirect URIs; a confidential client authenticates
// with private_key_jwt against the key set it names; no secret is in it.
func (s *Server) fetchDocument(clientID string) (*client, error) {
	s.documents++
	resp, err := fetcher.Get(s.reachable(clientID)) // #nosec G704 -- a test authorization server fetching a client's metadata document by its client_id is what the specification has a server do
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var doc struct {
		ClientID  string   `json:"client_id"`
		Redirects []string `json:"redirect_uris"`
		Method    string   `json:"token_endpoint_auth_method"`
		JWKS      string   `json:"jwks_uri"`
		Secret    string   `json:"client_secret"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 5<<10)).Decode(&doc) != nil {
		return nil, errInvalid
	}
	switch {
	case doc.ClientID != clientID, len(doc.Redirects) == 0, doc.Secret != "":
		return nil, errInvalid
	case doc.Method == "private_key_jwt" && isURL(doc.JWKS):
		return &client{method: "private_key_jwt", redirects: doc.Redirects, jwksURI: doc.JWKS}, nil
	case doc.Method == "none":
		return &client{method: "none", redirects: doc.Redirects}, nil
	}
	return nil, errInvalid
}

type invalid struct{}

func (invalid) Error() string { return "invalid" }

var errInvalid error = invalid{}

// verifyAssertion checks a client assertion (RFC 7523): ES256 under a key of
// the client's own key set, issued by and about the client, for this server
// alone (its issuer as the audience), live, and never seen before.
func (s *Server) verifyAssertion(c *client, clientID, assertion string) (string, bool) {
	ok, kid := s.checkAssertion(c, clientID, assertion)
	return kid, ok
}

func (s *Server) checkAssertion(c *client, clientID, assertion string) (bool, string) {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return false, ""
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	var claims struct {
		Iss string  `json:"iss"`
		Sub string  `json:"sub"`
		Aud any     `json:"aud"`
		Exp float64 `json:"exp"`
		Iat float64 `json:"iat"`
		Jti string  `json:"jti"`
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	cb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(hb, &header) != nil || json.Unmarshal(cb, &claims) != nil || header.Alg != "ES256" || len(sig) != 64 || header.Typ != "client-authentication+jwt" {
		return false, ""
	}
	resp, err := fetcher.Get(s.reachable(c.jwksURI)) // #nosec G704 -- the key set the fetched document names, as a server checking an assertion must read it
	if err != nil {
		return false, header.Kid
	}
	defer resp.Body.Close()
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&set) != nil {
		return false, header.Kid
	}
	var pub *ecdsa.PublicKey
	for _, k := range set.Keys {
		if k.Kid != header.Kid {
			continue
		}
		x, errx := base64.RawURLEncoding.DecodeString(k.X)
		y, erry := base64.RawURLEncoding.DecodeString(k.Y)
		if errx == nil && erry == nil {
			pub, _ = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		}
	}
	if pub == nil {
		return false, header.Kid
	}
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])})
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || !ecdsa.VerifyASN1(pub, sum[:], der) {
		return false, header.Kid
	}
	now := float64(time.Now().Unix())
	switch {
	case claims.Iss != clientID || claims.Sub != clientID:
		return false, header.Kid
	case claims.Aud != s.URL: // the issuer alone, a string (RFC 10070)
		return false, header.Kid
	case claims.Exp < now || claims.Iat > now+60 || claims.Jti == "" || s.assertions[claims.Jti]:
		return false, header.Kid
	}
	s.assertions[claims.Jti] = true
	return true, header.Kid
}

// authenticate checks the client at the token or revocation endpoint and
// says how it authenticated.
func (s *Server) authenticate(r *http.Request) (id, how string, ok bool) {
	id, how, ok, _ = s.authenticateKid(r)
	return id, how, ok
}

func (s *Server) authenticateKid(r *http.Request) (id, how string, ok bool, kid string) {
	if r.PostFormValue("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		id = r.PostFormValue("client_id")
		c, known := s.clients[id]
		if !known || c.method != "private_key_jwt" {
			return id, "private_key_jwt", false, ""
		}
		kid, ok = s.verifyAssertion(c, id, r.PostFormValue("client_assertion"))
		return id, "private_key_jwt", ok, kid
	}
	id, how, ok = s.authenticateSecret(r)
	return id, how, ok, ""
}

func (s *Server) authenticateSecret(r *http.Request) (id, how string, ok bool) {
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
	id, how, ok, kid := s.authenticateKid(r)
	rec := TokenRequest{Grant: r.PostFormValue("grant_type"), ClientID: id, Auth: how, Kid: kid, Resource: r.PostFormValue("resource")}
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
	case "client_credentials":
		// The client's own token (RFC 6749 §4.4): whoever authenticated is
		// the principal, and no refresh token is issued.
		g = &grant{clientID: id, scope: r.PostFormValue("scope"), service: true}
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", rec.Grant)
		return
	}
	rec.OK = true
	out := map[string]any{"token_type": "Bearer", "expires_in": int(s.AccessTTL / time.Second), "scope": g.scope}
	at := "at-" + random()
	s.access[at] = &accessToken{g: g, expires: time.Now().Add(s.AccessTTL)}
	out["access_token"] = at
	if !s.NoRefresh && !g.service && (rec.Grant == "authorization_code" || s.Rotate) {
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
		return known && !at.g.revoked && time.Now().Before(at.expires) && (at.g.resource == resource || at.g.service)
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

// DocumentFetches counts the client metadata documents the server fetched.
func (s *Server) DocumentFetches() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.documents
}

// LastRegistration is the body of the last registration request.
func (s *Server) LastRegistration() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastRegistration
}

// ScopeOf is the scope consented to for an access token presented as
// `Bearer <token>`, "" for one the server does not know.
func (s *Server) ScopeOf(authorization string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if at, ok := s.access[strings.TrimPrefix(authorization, "Bearer ")]; ok {
		return at.g.scope
	}
	return ""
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
