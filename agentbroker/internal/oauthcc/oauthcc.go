// Package oauthcc mints OAuth 2.0 access tokens by the client-credentials
// grant (RFC 6749 §4.4) for the upstream MCP gateway (Phase 27). The vaulted
// client secret is presented to the token endpoint only; the MCP server sees
// a short-lived token that expires on its own. Tokens are cached per
// credential until shortly before they expire, so a run of calls costs one
// mint, and are forgotten on demand (credential deleted, upstream said 401).
//
// The same minter serves an `oauth_login` credential (Phase 48): the access
// token is then minted from a vaulted refresh token (Refresh), and the two
// other requests that connection makes of a token endpoint, the code exchange
// that opens it (Exchange) and the revocation that ends it (Revoke), are here
// too, behind the one HTTP client and the one scrubber.
//
// Standard library only. Nothing here logs, returns or wraps the client secret
// or a minted token: every error text is scrubbed of both before it leaves.
package oauthcc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/netguard"
)

// Config is how the minter reaches token endpoints. It mirrors the upstream
// MCP client's settings so the same CA and plaintext rule apply to both legs.
type Config struct {
	// Timeout bounds one token request (default 10s).
	Timeout time.Duration
	// CA, when set, replaces the system roots for verifying the endpoint's TLS.
	CA *x509.CertPool
	// AllowHTTP permits a plaintext http:// token endpoint. Off by default: the
	// client secret would travel in the clear.
	AllowHTTP bool
	// Guard holds the fetches of URLs a server named (a login's metadata,
	// registration, token and revocation endpoints) to addresses the operator
	// vouched for (Phase 63). nil is a guard with nothing listed. A URL the
	// operator configured, an oauth_client's token_url, is not held to it.
	Guard *netguard.Guard
}

const (
	// maxBody bounds what is read back from a token endpoint.
	maxBody = 64 << 10
	// skew is subtracted from expires_in so a token is never injected in its
	// last seconds and refused on arrival.
	skew = 30 * time.Second
	// defaultTTL applies when the endpoint sends no expires_in (RFC 6749 §4.2.2
	// calls it RECOMMENDED, not required).
	defaultTTL = 5 * time.Minute
	// redacted replaces the secret or the token wherever one would appear in text.
	redacted = "[redacted]"
)

// Minter mints and caches tokens. Safe for concurrent use.
type Minter struct {
	http *http.Client
	// named reaches the endpoints an authorization server named for a login
	// (Phase 63): the same client behind the guard.
	named *http.Client
	allow bool
	now   func() time.Time
	mu    sync.Mutex
	cache map[string]entry
}

type entry struct {
	token   string
	expires time.Time
}

// New returns a minter built like the upstream MCP client: TLS 1.2 minimum,
// the configured CA, no redirects (a 3xx could move the client secret to a
// host the operator did not register).
func New(cfg Config) *Minter {
	return &Minter{http: NewHTTPClient(cfg), named: NewNamedHTTPClient(cfg), allow: cfg.AllowHTTP, now: time.Now, cache: map[string]entry{}}
}

// NewHTTPClient is the client every OAuth leg uses (the minter, and the
// discovery and registration of Phase 48): TLS 1.2 minimum, the configured CA,
// a bounded request, and no redirect followed.
func NewHTTPClient(cfg Config) *http.Client {
	hc, _ := newHTTPClient(cfg)
	return hc
}

func newHTTPClient(cfg Config) (*http.Client, *http.Transport) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.CA}
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, tr
}

// NewNamedHTTPClient is NewHTTPClient for a URL a server named rather than
// the operator (Phase 63): every request's host is resolved and checked by
// the guard, and the connection is made to the address that passed. The
// request's context says which target the fetch is for (netguard.WithHome).
func NewNamedHTTPClient(cfg Config) *http.Client {
	hc, tr := newHTTPClient(cfg)
	guard := cfg.Guard
	if guard == nil {
		guard = netguard.New(nil)
	}
	hc.Transport = guard.Transport(tr)
	return hc
}

// ValidateTokenURL applies the scheme rule an upstream URL gets: https, or
// http only when plaintext was allowed on purpose.
func ValidateTokenURL(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("oauthcc: invalid token url %q", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if !allowHTTP {
			return errors.New("oauthcc: plaintext http:// token endpoint refused (set PAM_UPSTREAM_ALLOW_HTTP to permit)")
		}
		return nil
	default:
		return fmt.Errorf("oauthcc: token url scheme %q is not http(s)", u.Scheme)
	}
}

// Token returns a live access token for key, minting one from the endpoint
// when none is cached. key identifies the credential (its row id); the cache
// never keys on the secret.
func (m *Minter) Token(ctx context.Context, key, tokenURL, clientID, clientSecret, scope string) (string, error) {
	if clientID == "" || clientSecret == "" {
		if tok, ok := m.cached(key); ok {
			return tok, nil
		}
		if err := ValidateTokenURL(tokenURL, m.allow); err != nil {
			return "", err
		}
		return "", errors.New("oauthcc: client id and secret are required")
	}
	return m.TokenAs(ctx, key, tokenURL, Client{ID: clientID, Secret: clientSecret, Method: AuthBasic}, scope)
}

// TokenAs is Token for a client that authenticates the way c says: its
// secret in the header or the form, or (Phase 63) an assertion it signs with
// its own key, private_key_jwt, in which case there is no secret to present
// or to hold. The token endpoint is the operator's own choice, so it is
// reached by the plain client, not the guarded one.
func (m *Minter) TokenAs(ctx context.Context, key, tokenURL string, c Client, scope string) (string, error) {
	if tok, ok := m.cached(key); ok {
		return tok, nil
	}
	if err := ValidateTokenURL(tokenURL, m.allow); err != nil {
		return "", err
	}
	if c.ID == "" {
		return "", errors.New("oauthcc: a client id is required")
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if scope != "" {
		form.Set("scope", scope)
	}
	body, status, err := m.post(ctx, m.http, tokenURL, c, form)
	if err != nil {
		return "", errors.New(scrub("oauthcc: token endpoint unreachable: "+err.Error(), c.Secret))
	}
	if status != http.StatusOK {
		return "", errors.New(scrub(fmt.Sprintf("oauthcc: token endpoint returned HTTP %d%s", status, errorField(body)), c.Secret))
	}
	var tr struct {
		AccessToken string          `json:"access_token"`
		TokenType   string          `json:"token_type"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", errors.New("oauthcc: token endpoint sent invalid JSON")
	}
	if tr.AccessToken == "" {
		return "", errors.New("oauthcc: token endpoint sent no access_token")
	}
	if !strings.EqualFold(tr.TokenType, "bearer") {
		// Only a bearer can be injected as Authorization: Bearer; anything else
		// (mac, dpop, …) would be presented wrongly and must not be cached.
		return "", errors.New("oauthcc: token endpoint issued a non-bearer token_type")
	}
	ttl := defaultTTL
	if secs, ok := expiresIn(tr.ExpiresIn); ok {
		ttl = time.Duration(secs) * time.Second
	}
	// Put holds it unless it is too short-lived to be worth holding: then
	// every call mints its own.
	m.Put(key, tr.AccessToken, ttl)
	return tr.AccessToken, nil
}

// Forget drops the cached token for key, so the next call mints a fresh one.
func (m *Minter) Forget(key string) {
	m.mu.Lock()
	delete(m.cache, key)
	m.mu.Unlock()
}

// ForgetAll drops every cached token.
func (m *Minter) ForgetAll() {
	m.mu.Lock()
	m.cache = map[string]entry{}
	m.mu.Unlock()
}

// Cached returns the live token held for key, if any: what a caller asks
// before it opens a refresh token to mint another (Phase 48).
func (m *Minter) Cached(key string) (string, bool) { return m.cached(key) }

func (m *Minter) cached(key string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.cache[key]
	if !ok {
		return "", false
	}
	if !m.now().Before(e.expires) {
		delete(m.cache, key)
		return "", false
	}
	return e.token, true
}

// expiresIn accepts the number RFC 6749 specifies and the quoted number some
// servers send.
func expiresIn(raw json.RawMessage) (int64, bool) {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" || s == "null" {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f <= 0 || f > 1<<31 {
		return 0, false
	}
	return int64(f), true
}

// errorField renders the RFC 6749 §5.2 error fields of a failure body, bounded.
func errorField(body []byte) string {
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error == "" {
		return ""
	}
	msg := e.Error
	if e.Description != "" {
		msg += ": " + e.Description
	}
	if len(msg) > 120 {
		msg = msg[:120] + "…"
	}
	return " (" + msg + ")"
}

// scrub removes every occurrence of the given values from text.
func scrub(text string, values ...string) string {
	for _, v := range values {
		if v != "" {
			text = strings.ReplaceAll(text, v, redacted)
		}
	}
	return text
}
