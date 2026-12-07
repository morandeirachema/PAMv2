package oauthcc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Token-endpoint authentication methods a login's client may use (RFC 7591
// §2): the secret in an Authorization header, the secret in the form, or no
// secret at all, which is a public client held to PKCE.
const (
	AuthBasic = "client_secret_basic"
	AuthPost  = "client_secret_post"
	AuthNone  = "none"
	// AuthPrivateKeyJWT is a JWT the client signs with its own key (RFC 7523
	// §2.2), which the server checks against the key set the client
	// publishes: no secret is shared (Phase 56).
	AuthPrivateKeyJWT = "private_key_jwt"
)

// Client is how PAMvMCP presents itself to a token endpoint as the OAuth
// client of an upstream (Phase 48): the id it registered or was given, the
// secret if it has one, and where the secret goes.
type Client struct {
	ID     string
	Secret string
	Method string
	// Assert signs a client assertion for an audience, and Issuer is that
	// audience, the authorization server's issuer identifier: what a
	// private_key_jwt client presents instead of a secret (Phase 56).
	Assert func(audience string) (string, error)
	Issuer string
}

// ErrInvalidGrant is a token endpoint saying the code or the refresh token
// presented is no good (RFC 6749 §5.2, `invalid_grant`): the connection it
// belonged to is over, and no retry with the same token will mend it.
var ErrInvalidGrant = errors.New("oauthcc: the grant is no longer valid")

// Tokens is what a token endpoint answered a code exchange or a refresh.
type Tokens struct {
	Access string
	// Refresh is the refresh token the answer carried: on an exchange the one
	// the connection will live on, on a refresh the next one when the server
	// rotates them, and "" when it sent none (the one presented stays).
	Refresh string
	// Scope is the scope granted, when the server says ("" = as requested).
	Scope string
	TTL   time.Duration
}

// Exchange trades an authorization code for tokens (RFC 6749 §4.1.3) with the
// PKCE verifier of the request that obtained it (RFC 7636) and the resource
// the tokens are for (RFC 8707). The access token is cached under key as a
// minted one is.
func (m *Minter) Exchange(ctx context.Context, key, tokenURL string, c Client, code, verifier, redirectURI, resource string) (Tokens, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirectURI}}
	return m.grant(ctx, key, tokenURL, c, form, resource, code, verifier)
}

// Refresh mints an access token from a refresh token (RFC 6749 §6) and caches
// it under key. A server that rotates refresh tokens answers the next one in
// Tokens.Refresh: the caller must keep it in place of the one it presented,
// which that server will no longer honour.
func (m *Minter) Refresh(ctx context.Context, key, tokenURL string, c Client, refreshToken, scope, resource string) (Tokens, error) {
	if refreshToken == "" {
		return Tokens{}, errors.New("oauthcc: no refresh token")
	}
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	if scope != "" {
		form.Set("scope", scope)
	}
	return m.grant(ctx, key, tokenURL, c, form, resource, refreshToken)
}

// grant posts one token request and reads the answer; secrets names the
// values that must not appear in an error (the code, the verifier, the
// refresh token), beside the client secret.
func (m *Minter) grant(ctx context.Context, key, tokenURL string, c Client, form url.Values, resource string, secrets ...string) (Tokens, error) {
	if err := ValidateTokenURL(tokenURL, m.allow); err != nil {
		return Tokens{}, err
	}
	if c.ID == "" {
		return Tokens{}, errors.New("oauthcc: a client id is required")
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	secrets = append(secrets, c.Secret)
	body, status, err := m.post(ctx, m.named, tokenURL, c, form)
	if err != nil {
		return Tokens{}, errors.New(scrub("oauthcc: token endpoint unreachable: "+err.Error(), secrets...))
	}
	if status != http.StatusOK {
		msg := scrub(fmt.Sprintf("oauthcc: token endpoint returned HTTP %d%s", status, errorField(body)), secrets...)
		if errorCode(body) == "invalid_grant" {
			return Tokens{}, fmt.Errorf("%w: %s", ErrInvalidGrant, msg)
		}
		return Tokens{}, errors.New(msg)
	}
	var tr struct {
		AccessToken  string          `json:"access_token"`
		RefreshToken string          `json:"refresh_token"`
		TokenType    string          `json:"token_type"`
		Scope        string          `json:"scope"`
		ExpiresIn    json.RawMessage `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tr); err != nil {
		return Tokens{}, errors.New("oauthcc: token endpoint sent invalid JSON")
	}
	if tr.AccessToken == "" {
		return Tokens{}, errors.New("oauthcc: token endpoint sent no access_token")
	}
	if !strings.EqualFold(tr.TokenType, "bearer") {
		return Tokens{}, errors.New("oauthcc: token endpoint issued a non-bearer token_type")
	}
	ttl := defaultTTL
	if secs, ok := expiresIn(tr.ExpiresIn); ok {
		ttl = time.Duration(secs) * time.Second
	}
	m.Put(key, tr.AccessToken, ttl)
	return Tokens{Access: tr.AccessToken, Refresh: tr.RefreshToken, Scope: tr.Scope, TTL: ttl}, nil
}

// Put caches token under key for ttl less the skew every minted token gets; a
// token too short-lived to hold is not held.
func (m *Minter) Put(key, token string, ttl time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key == "" || token == "" || ttl <= skew {
		delete(m.cache, key)
		return
	}
	m.cache[key] = entry{token: token, expires: m.now().Add(ttl - skew)}
}

// Revoke tells the server's revocation endpoint (RFC 7009) that a refresh
// token is over, and with it the tokens issued from it. The RFC answers 200
// for a token it does not know, so any other status is a failure to revoke.
func (m *Minter) Revoke(ctx context.Context, revokeURL string, c Client, refreshToken string) error {
	if err := ValidateTokenURL(revokeURL, m.allow); err != nil {
		return err
	}
	form := url.Values{"token": {refreshToken}, "token_type_hint": {"refresh_token"}}
	body, status, err := m.post(ctx, m.named, revokeURL, c, form)
	if err != nil {
		return errors.New(scrub("oauthcc: revocation endpoint unreachable: "+err.Error(), refreshToken, c.Secret))
	}
	if status != http.StatusOK {
		return errors.New(scrub(fmt.Sprintf("oauthcc: revocation endpoint returned HTTP %d%s", status, errorField(body)), refreshToken, c.Secret))
	}
	return nil
}

// post sends one form to a token or revocation endpoint with the client
// authenticated the way it was registered, through hc: the guarded client
// for an endpoint a server named, the plain one for the operator's.
func (m *Minter) post(ctx context.Context, hc *http.Client, endpoint string, c Client, form url.Values) ([]byte, int, error) {
	switch c.Method {
	case AuthPrivateKeyJWT:
		// A fresh assertion per request, for this server alone (its issuer).
		if c.Assert == nil || c.Issuer == "" {
			return nil, 0, errors.New("a private_key_jwt client needs its key and the server's issuer")
		}
		assertion, err := c.Assert(c.Issuer)
		if err != nil {
			return nil, 0, fmt.Errorf("the client assertion could not be signed: %w", err)
		}
		form.Set("client_id", c.ID)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
	case AuthPost:
		form.Set("client_id", c.ID)
		form.Set("client_secret", c.Secret)
	case AuthNone:
		form.Set("client_id", c.ID) // a public client names itself in the body (RFC 6749 §3.2.1)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	if c.Method == AuthBasic || c.Method == "" && c.Secret != "" {
		// RFC 6749 §2.3.1: both halves form-urlencoded before the Basic encoding.
		req.SetBasicAuth(url.QueryEscape(c.ID), url.QueryEscape(c.Secret))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return body, resp.StatusCode, nil
}

// errorCode is the RFC 6749 §5.2 `error` of a failure body, or "".
func errorCode(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	return e.Error
}
