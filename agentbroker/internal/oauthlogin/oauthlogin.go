// Package oauthlogin is the part of an OAuth 2.1 client that comes before a
// token: finding the authorization server of an upstream that answers 401,
// registering with it, and building the request an administrator consents to
// in a browser (Phase 48). An MCP server or an API that accepts only a user's
// login cannot be given a vaulted bearer; PAMvMCP becomes its OAuth client.
//
// Discovery follows the MCP authorization specification: the protected
// resource's metadata (RFC 9728), named by the `resource_metadata` of its 401
// or found at the well-known path, then the authorization server's metadata
// (RFC 8414, or OpenID Connect discovery). Registration is RFC 7591. The
// request is an authorization code with PKCE S256 (RFC 7636) naming the
// resource (RFC 8707). The token endpoint's side is oauthcc's.
//
// Every URL this package fetches was named by the upstream or by its
// authorization server. So: https only (http when plaintext upstreams were
// allowed on purpose), no redirect followed, bodies bounded, the resource and
// the issuer each checked against what was asked for, and nothing a server
// answered is returned except the fields read from it. And since Phase 63
// none of them is fetched at an address inside the operator's network that
// the operator did not vouch for: the client is oauthcc's guarded one, and
// the caller's context names the target (netguard.WithHome).
package oauthlogin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/morandeirachema/pamv2/agentbroker/internal/netguard"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthcc"
)

const (
	// maxBody bounds a metadata or registration document.
	maxBody = 256 << 10
	// maxServers bounds the authorization servers a resource may list.
	maxServers = 16
	// maxURL bounds any URL taken from a server's answer.
	maxURL = 2048
	// probeBody is the unauthenticated request an MCP endpoint is asked, to be
	// told who its authorization server is.
	probeBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"pamvmcp","version":"discovery"}}}`
)

// Server is what discovery found: where consent is asked and tokens are
// minted for one protected resource.
type Server struct {
	// Resource is the resource identifier its metadata declares (RFC 9728),
	// which is what a token request names (RFC 8707).
	Resource string
	// Issuer is the authorization server; the four endpoints are its own.
	Issuer       string
	AuthorizeURL string
	TokenURL     string
	// RegisterURL and RevokeURL are "" when the server offers neither dynamic
	// registration nor revocation.
	RegisterURL string
	RevokeURL   string
	// AuthMethods is token_endpoint_auth_methods_supported (nil = the RFC 8414
	// default, client_secret_basic).
	AuthMethods []string
	// Scopes is what the resource says a client should ask for (nil = nothing
	// in particular).
	Scopes []string
	// MetadataDocuments is client_id_metadata_document_supported: the server
	// takes a client_id that is the URL of the client's metadata document
	// (MCP 2026-07-28, Phase 56). IssParameter is
	// authorization_response_iss_parameter_supported: every authorization
	// response names the issuer (RFC 9207), and one that does not is to be
	// refused. SigningAlgs is token_endpoint_auth_signing_alg_values_supported.
	MetadataDocuments bool
	IssParameter      bool
	SigningAlgs       []string
}

// TakesClientKey reports whether PAMvMCP may be this server's client by its
// metadata document: the server supports the documents and a client that
// signs an ES256 assertion (private_key_jwt) at its token endpoint.
func (srv *Server) TakesClientKey() bool {
	return srv.MetadataDocuments && slices.Contains(srv.AuthMethods, oauthcc.AuthPrivateKeyJWT) &&
		(len(srv.SigningAlgs) == 0 || slices.Contains(srv.SigningAlgs, "ES256"))
}

// Finder discovers and registers. Safe for concurrent use.
type Finder struct {
	http      *http.Client
	allowHTTP bool
	// guard is the one the client is held to (Phase 63): discovery also asks
	// it about the endpoints a server names for later, so a login whose token
	// endpoint points inward is refused when it is started, not when its
	// consent comes back.
	guard *netguard.Guard
}

// New returns a Finder that reaches servers the way the minter reaches the
// endpoints a server named: behind the guard.
func New(cfg oauthcc.Config) *Finder {
	if cfg.Guard == nil {
		cfg.Guard = netguard.New(nil)
	}
	return &Finder{http: oauthcc.NewNamedHTTPClient(cfg), allowHTTP: cfg.AllowHTTP, guard: cfg.Guard}
}

// ErrSeveralServers is returned, wrapped with their names, when a resource
// lists more than one authorization server and none was chosen: picking one
// for the operator would be picking who holds the consent.
var ErrSeveralServers = errors.New("oauthlogin: the resource names several authorization servers; name one")

var resourceMetadataRE = regexp.MustCompile(`(?i)resource_metadata\s*=\s*(?:"([^"]*)"|([^\s,]+))`)

// Discover finds the authorization server of the protected resource at
// resourceURL. mcp says how to provoke its 401: an MCP endpoint is sent an
// unauthenticated initialize, anything else a GET. want, when set, is the
// authorization server the operator chose and must be one the resource lists.
func (f *Finder) Discover(ctx context.Context, resourceURL string, mcp bool, want string) (*Server, error) {
	res, err := f.checkURL(resourceURL, "the target's url")
	if err != nil {
		return nil, err
	}
	var prm struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
		Scopes   []string `json:"scopes_supported"`
	}
	var found bool
	var lastErr error
	for _, candidate := range f.resourceMetadataURLs(ctx, res, mcp) {
		if _, err := f.checkURL(candidate, "the resource metadata url"); err != nil {
			lastErr = err
			continue
		}
		if err := f.getJSON(ctx, candidate, &prm); err != nil {
			// A place the guard will not go ends the search: a resource that
			// names its metadata inside the operator's network is not asked
			// where else it might be (Phase 63).
			var refused *netguard.Refused
			if errors.As(err, &refused) {
				return nil, fmt.Errorf("oauthlogin: the resource metadata of %s: %w", res.String(), err)
			}
			lastErr = err
			continue
		}
		found = true
		break
	}
	if !found {
		if lastErr == nil {
			lastErr = errors.New("nothing answered")
		}
		return nil, fmt.Errorf("oauthlogin: no protected-resource metadata for %s (RFC 9728): %w", res.String(), lastErr)
	}
	if !sameResource(prm.Resource, res) {
		return nil, fmt.Errorf("oauthlogin: the metadata is for resource %q, not for %s", clip(prm.Resource), res.String())
	}
	if len(prm.Servers) == 0 || len(prm.Servers) > maxServers {
		return nil, fmt.Errorf("oauthlogin: the resource names %d authorization servers", len(prm.Servers))
	}
	issuer := prm.Servers[0]
	switch {
	case want != "":
		if !slices.Contains(prm.Servers, want) {
			return nil, fmt.Errorf("oauthlogin: %q is not an authorization server of this resource (it names %s)", clip(want), clip(strings.Join(prm.Servers, ", ")))
		}
		issuer = want
	case len(prm.Servers) > 1:
		return nil, fmt.Errorf("%w: %s", ErrSeveralServers, clip(strings.Join(prm.Servers, ", ")))
	}
	srv, err := f.serverMetadata(ctx, issuer)
	if err != nil {
		return nil, err
	}
	srv.Resource, srv.Scopes = prm.Resource, prm.Scopes
	return srv, nil
}

// resourceMetadataURLs lists where the resource's metadata may be, best
// first: what its 401 names, then the well-known path with the resource's own
// path inserted (RFC 9728 §3.1), then the root form.
func (f *Finder) resourceMetadataURLs(ctx context.Context, res *url.URL, mcp bool) []string {
	var out []string
	if named := f.challenge(ctx, res, mcp); named != "" {
		out = append(out, named)
	}
	origin := res.Scheme + "://" + res.Host
	if p := strings.TrimRight(res.EscapedPath(), "/"); p != "" {
		out = append(out, origin+"/.well-known/oauth-protected-resource"+p)
	}
	return append(out, origin+"/.well-known/oauth-protected-resource")
}

// challenge asks the resource without a credential and reads the
// resource_metadata of the Bearer challenge on its 401 (RFC 9728 §5.1). A
// resource that answers anything else names nothing here.
func (f *Finder) challenge(ctx context.Context, res *url.URL, mcp bool) string {
	method, body := http.MethodGet, io.Reader(nil)
	if mcp {
		method, body = http.MethodPost, strings.NewReader(probeBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, res.String(), body)
	if err != nil {
		return ""
	}
	if mcp {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	resp, err := f.http.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode != http.StatusUnauthorized {
		return ""
	}
	for _, h := range resp.Header.Values("WWW-Authenticate") {
		if m := resourceMetadataRE.FindStringSubmatch(h); m != nil {
			named := m[1] + m[2]
			if u, err := url.Parse(named); err == nil && !u.IsAbs() {
				named = res.ResolveReference(u).String() // a relative reference is the resource's own
			}
			return named
		}
	}
	return ""
}

// serverMetadata reads an authorization server's metadata from where RFC 8414
// puts it, then from the two places OpenID Connect discovery may, and holds
// it to its own issuer: a document that says it is another server's is
// refused (RFC 8414 §3.3).
func (f *Finder) serverMetadata(ctx context.Context, issuer string) (*Server, error) {
	iss, err := f.checkURL(issuer, "the authorization server")
	if err != nil {
		return nil, err
	}
	origin, path := iss.Scheme+"://"+iss.Host, strings.TrimRight(iss.EscapedPath(), "/")
	candidates := []string{origin + "/.well-known/oauth-authorization-server" + path, origin + "/.well-known/openid-configuration" + path}
	if path != "" {
		candidates = append(candidates, origin+path+"/.well-known/openid-configuration")
	}
	var md struct {
		Issuer       string   `json:"issuer"`
		AuthorizeURL string   `json:"authorization_endpoint"`
		TokenURL     string   `json:"token_endpoint"`
		RegisterURL  string   `json:"registration_endpoint"`
		RevokeURL    string   `json:"revocation_endpoint"`
		Responses    []string `json:"response_types_supported"`
		PKCE         []string `json:"code_challenge_methods_supported"`
		AuthMethods  []string `json:"token_endpoint_auth_methods_supported"`
		SigningAlgs  []string `json:"token_endpoint_auth_signing_alg_values_supported"`
		Documents    bool     `json:"client_id_metadata_document_supported"`
		IssParameter bool     `json:"authorization_response_iss_parameter_supported"`
	}
	var lastErr error
	for _, c := range candidates {
		md.Issuer = ""
		if lastErr = f.getJSON(ctx, c, &md); lastErr == nil {
			break
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("oauthlogin: no metadata for authorization server %s (RFC 8414): %w", iss.String(), lastErr)
	}
	if strings.TrimRight(md.Issuer, "/") != strings.TrimRight(issuer, "/") {
		return nil, fmt.Errorf("oauthlogin: the metadata at %s is for issuer %q", iss.String(), clip(md.Issuer))
	}
	// PKCE is what binds the code to this client: a server that does not say
	// it supports S256 is not asked for one.
	if !slices.Contains(md.PKCE, "S256") {
		return nil, fmt.Errorf("oauthlogin: authorization server %s does not offer PKCE S256", iss.String())
	}
	if len(md.Responses) > 0 && !slices.Contains(md.Responses, "code") {
		return nil, fmt.Errorf("oauthlogin: authorization server %s does not offer the authorization code flow", iss.String())
	}
	// The issuer kept is the server's own spelling of it: an authorization
	// response's `iss` is compared with it exactly (RFC 9207), and a client
	// is bound to it.
	srv := &Server{Issuer: md.Issuer, AuthorizeURL: md.AuthorizeURL, TokenURL: md.TokenURL, RegisterURL: md.RegisterURL, RevokeURL: md.RevokeURL, AuthMethods: md.AuthMethods,
		SigningAlgs: md.SigningAlgs, MetadataDocuments: md.Documents, IssParameter: md.IssParameter}
	// The authorization endpoint is where a human's browser is sent with the
	// request that asks for their consent: https, whatever plaintext was
	// allowed for the fetches PAMvMCP makes itself (Phase 63).
	if err := consentURL(srv.AuthorizeURL); err != nil {
		return nil, err
	}
	// The endpoints PAMvMCP will post to later, for this login: each a URL,
	// and none at an address the guard would refuse then. Asked now, so the
	// login is not started; the connection made later is checked again and
	// pinned, whatever the name answers by then.
	for _, e := range []struct{ what, raw string }{{"token_endpoint", srv.TokenURL}, {"registration_endpoint", srv.RegisterURL}, {"revocation_endpoint", srv.RevokeURL}} {
		if e.raw == "" && e.what != "token_endpoint" {
			continue
		}
		u, err := f.checkURL(e.raw, e.what)
		if err != nil {
			return nil, err
		}
		if _, err := f.guard.Check(ctx, u.Hostname()); err != nil {
			return nil, fmt.Errorf("oauthlogin: the %s of %s: %w", e.what, iss.String(), err)
		}
	}
	return srv, nil
}

// consentURL holds an authorization endpoint to what a browser may be sent
// to with a consent request: an absolute https URL with a host and no user
// or fragment, or http on a loopback host, where a development server lives.
func consentURL(raw string) error {
	if len(raw) > maxURL {
		return errors.New("oauthlogin: authorization_endpoint is too long")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("oauthlogin: authorization_endpoint is not a usable URL: %q", clip(raw))
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	loopback := host == "localhost" || ip != nil && ip.IsLoopback()
	if u.Scheme == "https" || u.Scheme == "http" && loopback {
		return nil
	}
	return fmt.Errorf("oauthlogin: authorization_endpoint %q is not https: a consent is asked over https only", clip(raw))
}

// Register registers PAMvMCP with the server as a client that redirects to
// redirectURI (RFC 7591), and returns the client the server made of it. The
// method asked for is the strongest the server lists: PAMvMCP can keep a
// secret, so it asks to be a confidential client where it may. It is a web
// application, as MCP 2026-07-28 has a client say. Registration is the
// fallback that revision keeps for servers without metadata documents.
func (f *Finder) Register(ctx context.Context, srv *Server, redirectURI, name string) (oauthcc.Client, error) {
	if srv.RegisterURL == "" {
		return oauthcc.Client{}, errors.New("oauthlogin: the authorization server has no registration endpoint; register the agent broker there and supply the client id")
	}
	ask := map[string]any{
		"client_name": name, "redirect_uris": []string{redirectURI},
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		"token_endpoint_auth_method": PreferredMethod(srv.AuthMethods, true),
		"application_type":           "web",
	}
	raw, _ := json.Marshal(ask)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.RegisterURL, bytes.NewReader(raw))
	if err != nil {
		return oauthcc.Client{}, fmt.Errorf("oauthlogin: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := f.http.Do(req)
	if err != nil {
		return oauthcc.Client{}, fmt.Errorf("oauthlogin: registration endpoint unreachable: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return oauthcc.Client{}, fmt.Errorf("oauthlogin: registration endpoint returned HTTP %d", resp.StatusCode)
	}
	var got struct {
		ClientID string `json:"client_id"`
		Secret   string `json:"client_secret"`
		Method   string `json:"token_endpoint_auth_method"`
	}
	if err := json.Unmarshal(body, &got); err != nil || got.ClientID == "" || len(got.ClientID) > 256 {
		return oauthcc.Client{}, errors.New("oauthlogin: the registration answer names no usable client_id")
	}
	c := oauthcc.Client{ID: got.ClientID, Secret: got.Secret, Method: got.Method}
	switch {
	case c.Secret == "":
		c.Method = oauthcc.AuthNone
	case c.Method != oauthcc.AuthPost:
		c.Method = oauthcc.AuthBasic
	}
	return c, nil
}

// PreferredMethod picks how a client authenticates at the token endpoint from
// what the server lists (nil = the RFC 8414 default, client_secret_basic):
// with a secret in hand the header, else the form; without one, none.
func PreferredMethod(supported []string, secret bool) string {
	if !secret {
		return oauthcc.AuthNone
	}
	switch {
	case len(supported) == 0 || slices.Contains(supported, oauthcc.AuthBasic):
		return oauthcc.AuthBasic
	case slices.Contains(supported, oauthcc.AuthPost):
		return oauthcc.AuthPost
	}
	return oauthcc.AuthNone
}

// NewVerifier returns a PKCE code verifier: 32 random bytes, 43 characters
// of the unreserved alphabet (RFC 7636 §4.1).
func NewVerifier() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Challenge is the S256 code challenge of a verifier (RFC 7636 §4.2).
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthorizationURL is where the human consents: the server's authorization
// endpoint with an authorization-code request for this client, bound to the
// verifier by its challenge, to this start by state, and to the resource.
func AuthorizationURL(srv *Server, clientID, redirectURI, state, challenge, scope string) (string, error) {
	u, err := url.Parse(srv.AuthorizeURL)
	if err != nil {
		return "", fmt.Errorf("oauthlogin: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if scope != "" {
		q.Set("scope", scope)
	}
	if srv.Resource != "" {
		q.Set("resource", srv.Resource)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// checkURL holds a URL a server named to what PAMvMCP will fetch: absolute,
// https (http only when plaintext was allowed), a host, no user, no fragment.
func (f *Finder) checkURL(raw, what string) (*url.URL, error) {
	if len(raw) > maxURL {
		return nil, fmt.Errorf("oauthlogin: %s is too long", what)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("oauthlogin: %s is not a usable URL: %q", what, clip(raw))
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && f.allowHTTP:
	case u.Scheme == "http":
		return nil, fmt.Errorf("oauthlogin: %s is plaintext http:// (%q): refused (set PAM_UPSTREAM_ALLOW_HTTP to permit)", what, clip(raw))
	default:
		return nil, fmt.Errorf("oauthlogin: %s has scheme %q", what, clip(u.Scheme))
	}
	return u, nil
}

// getJSON fetches one metadata document: a 200 with a JSON object, bounded.
func (f *Finder) getJSON(ctx context.Context, raw string, into any) error {
	if _, err := f.checkURL(raw, "a metadata url"); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := f.http.Do(req)
	if err != nil {
		// A fetch the guard refused says so: the operator is the one who can
		// vouch for the host, and has to be told which.
		var refused *netguard.Refused
		if errors.As(err, &refused) {
			return refused
		}
		return fmt.Errorf("%s unreachable", clip(raw))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered HTTP %d", clip(raw), resp.StatusCode)
	}
	if err := json.Unmarshal(body, into); err != nil {
		return fmt.Errorf("%s is not a JSON document", clip(raw))
	}
	return nil
}

// sameResource reports whether a metadata document's resource is the one that
// was asked about: the same origin, and a path that is the asked path or a
// parent of it on a segment boundary (an API's metadata may describe the API
// and not each path under it). Anything else is another resource's document.
func sameResource(declared string, asked *url.URL) bool {
	d, err := url.Parse(declared)
	if err != nil || d.Host == "" || !strings.EqualFold(d.Scheme, asked.Scheme) || !strings.EqualFold(d.Host, asked.Host) || d.RawQuery != "" || d.Fragment != "" {
		return false
	}
	dp, ap := strings.TrimRight(d.EscapedPath(), "/"), strings.TrimRight(asked.EscapedPath(), "/")
	return dp == ap || strings.HasPrefix(ap, dp+"/")
}

// clip bounds a string a server supplied before it is put in an error.
func clip(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
