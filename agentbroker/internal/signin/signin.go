// Package signin is PAMvMCP as an OpenID Connect relying party (Phase 52).
// A human who is signed on to the console with their own key signs in at an
// identity provider their sessions come from, an issuer declared
// `delegation: user` with `signin:`, and the subject of the ID token that
// provider answers is bound to them as proven.
//
// This package is the provider's half: its discovery document, the
// authorization request (the code flow, PKCE S256, a nonce, the `openid`
// scope) and the code exchange that answers the ID token. The token itself is
// verified by jwtid, with the keys the front door already holds for the
// issuer; what binds the request to the browser and to the human is the api's.
package signin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthcc"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthlogin"
)

const (
	// maxDocument bounds the discovery document and the token answer.
	maxDocument = 256 << 10
	// maxURL bounds an endpoint the provider names.
	maxURL = 2048
	// Scope is what a sign-in asks for: an ID token, nothing else.
	Scope = "openid"
)

// Provider is what discovery found: where the human signs in and where the
// code is exchanged.
type Provider struct {
	Issuer      string
	Authorize   string
	Token       string
	AuthMethods []string
	// IssParameter is authorization_response_iss_parameter_supported: every
	// authorization response names the issuer (RFC 9207), and one that does
	// not is refused (Phase 56).
	IssParameter bool
}

// Discover reads the provider's discovery document from
// <issuer>/.well-known/openid-configuration (OpenID Connect Discovery §4) and
// holds it to that issuer: a document for another issuer, without an
// authorization or a token endpoint, with an endpoint PAMvMCP would not
// fetch, or that offers neither the code flow nor PKCE S256 where they are
// listed, is refused. A public client, whose code PKCE alone binds, needs
// S256 listed.
func Discover(ctx context.Context, c jwtid.SignInClient) (*Provider, error) {
	if c.HTTP == nil || !jwtid.WebURL(c.Issuer) {
		return nil, errors.New("signin: the issuer is not one the agent broker can reach")
	}
	where := strings.TrimRight(c.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, where, nil)
	if err != nil {
		return nil, fmt.Errorf("signin: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("signin: the discovery document at %s could not be read", where)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxDocument))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("signin: the discovery document at %s answered HTTP %d", where, resp.StatusCode)
	}
	var doc struct {
		Issuer      string   `json:"issuer"`
		Authorize   string   `json:"authorization_endpoint"`
		Token       string   `json:"token_endpoint"`
		Responses   []string `json:"response_types_supported"`
		PKCE        []string `json:"code_challenge_methods_supported"`
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
		IssParam    bool     `json:"authorization_response_iss_parameter_supported"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("signin: the discovery document at %s is not a JSON document", where)
	}
	switch {
	case doc.Issuer != c.Issuer:
		// OpenID Connect Discovery §4.3: exactly the issuer it was read for.
		return nil, fmt.Errorf("signin: the discovery document at %s is for issuer %q", where, clip(doc.Issuer))
	case !endpoint(doc.Authorize) || !endpoint(doc.Token):
		return nil, fmt.Errorf("signin: the discovery document at %s names no usable authorization_endpoint and token_endpoint (https, or http on loopback)", where)
	case len(doc.Responses) > 0 && !slices.Contains(doc.Responses, "code"):
		return nil, fmt.Errorf("signin: the provider at %s does not offer the authorization code flow", c.Issuer)
	case len(doc.PKCE) > 0 && !slices.Contains(doc.PKCE, "S256"), c.ClientSecret == "" && !slices.Contains(doc.PKCE, "S256"):
		return nil, fmt.Errorf("signin: the provider at %s does not offer PKCE S256", c.Issuer)
	}
	return &Provider{Issuer: c.Issuer, Authorize: doc.Authorize, Token: doc.Token, AuthMethods: doc.AuthMethods, IssParameter: doc.IssParam}, nil
}

func endpoint(raw string) bool { return raw != "" && len(raw) <= maxURL && jwtid.WebURL(raw) }

// AuthorizationURL is where the human signs in: an authorization-code request
// for the client, bound to the verifier by its challenge, to this sign-in by
// state, and to the ID token by nonce.
func AuthorizationURL(p *Provider, clientID, redirectURI, state, challenge, nonce string) (string, error) {
	u, err := url.Parse(p.Authorize)
	if err != nil {
		return "", fmt.Errorf("signin: %w", err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", Scope)
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// Exchange trades the code for the provider's answer (OpenID Connect Core
// §3.1.3) with the PKCE verifier of the request, the client authenticated as
// the provider lists, and returns the ID token. An error never carries the
// code, the verifier or the client secret.
func Exchange(ctx context.Context, c jwtid.SignInClient, p *Provider, code, verifier, redirectURI string) (string, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirectURI}}
	method := oauthlogin.PreferredMethod(p.AuthMethods, c.ClientSecret != "")
	switch method {
	case oauthcc.AuthPost:
		form.Set("client_id", c.ClientID)
		form.Set("client_secret", c.ClientSecret)
	case oauthcc.AuthNone:
		form.Set("client_id", c.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("signin: %w", err)
	}
	if method == oauthcc.AuthBasic {
		// RFC 6749 §2.3.1: both halves form-urlencoded before the encoding.
		req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	scrub := func(s string) string {
		for _, v := range []string{code, verifier, c.ClientSecret} {
			if len(v) >= 4 {
				s = strings.ReplaceAll(s, v, "[redacted]")
			}
		}
		return s
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", errors.New(scrub("signin: the token endpoint could not be reached: " + err.Error()))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxDocument))
	var answer struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(body, &answer)
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("signin: the token endpoint answered HTTP %d", resp.StatusCode)
		if answer.Error != "" {
			msg += " (" + clip(answer.Error) + ")"
		}
		return "", errors.New(scrub(msg))
	}
	if answer.IDToken == "" {
		return "", errors.New("signin: the token endpoint answered no id_token")
	}
	return answer.IDToken, nil
}

// clip bounds a string a provider supplied before it is put in an error.
func clip(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
