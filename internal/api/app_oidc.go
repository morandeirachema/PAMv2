package api

// app_oidc.go is Phase 303: an application can authenticate to the
// application-secrets API with a short-lived OIDC token from a trusted issuer
// — a CI job's, a cloud workload's — instead of a bearer key it has to store.
//
// The bearer key was the weak point of an otherwise careful surface: a
// long-lived secret, written into a pipeline's settings, whose only job is to
// fetch other secrets. A workload already has an identity its platform will
// vouch for, for a few minutes at a time; binding the application to that
// identity leaves nothing in the pipeline to steal.
//
// The trust decisions, each made here and nowhere else:
//
//   - WHICH issuer: one, from configuration. Its keys are fetched from an
//     address that comes from configuration (or from that issuer's own
//     discovery document) — never from anything inside the token, so a token
//     cannot name its own verifier.
//   - WHICH audience: one, from configuration, and required. A token minted
//     for another service by the same issuer is not a token for PAMv1.
//   - WHICH application: the one whose oidc_subject equals the token's `sub`,
//     exactly. No patterns: `repo:acme/billing*` also matches
//     `repo:acme/billing-evil`, and an identity binding is the wrong place to
//     find that out.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/oidc"
	"github.com/morandeirachema/pamv2/internal/store"
)

// AppOIDC configures workload identity for the application-secrets API.
type AppOIDC struct {
	// Issuer is the exact `iss` a token must carry (PAM_APP_OIDC_ISSUER) — or,
	// since Phase 314, a comma-separated list of them: a deployment may
	// trust GitHub Actions and its own Kubernetes cluster at once. Each is
	// verified with its own keys; the first is the one a binding made
	// without naming an issuer belongs to.
	Issuer string
	// JWKSURL is where the issuer's signing keys are fetched
	// (PAM_APP_OIDC_JWKS_URL). Empty means: ask the issuer's discovery
	// document, once. Only with a single issuer; several are each
	// discovered.
	JWKSURL string
	// Audience is the `aud` a token must carry (PAM_APP_OIDC_AUDIENCE).
	Audience string
	// HTTPClient is used for the JWKS and discovery fetches; nil uses a
	// default with a short timeout.
	HTTPClient *http.Client
}

// appOIDCState is the configured verifier with what it has learned at run
// time: the discovered JWKS address and a short-lived copy of the keys.
type appOIDCState struct {
	cfg AppOIDC
	hc  *http.Client

	mu      sync.Mutex
	jwksURL string
	cache   *jwksCache
}

// jwksCacheTTL is how long a fetched key set is reused. Issuers rotate keys
// on the scale of days and publish the new one ahead of using it; without a
// cache every secret fetch by every workload is also a request to the issuer.
const jwksCacheTTL = 5 * time.Minute

// jwksBustEvery bounds how often an unknown key id may force a fresh fetch.
// A token signed by a key newer than the cache needs one; a stream of forged
// tokens with random key ids must not turn PAMv1 into a request generator
// aimed at the issuer.
const jwksBustEvery = time.Minute

// jwksCache is an http.RoundTripper that remembers the body of one GET — the
// JWKS document — so oidc.VerifyRS256, which fetches the keys on every call,
// can be reused unchanged.
type jwksCache struct {
	base http.RoundTripper
	url  string

	mu      sync.Mutex
	body    []byte
	fetched time.Time
	busted  time.Time
}

// RoundTrip serves the cached JWKS while it is fresh and fetches otherwise.
func (c *jwksCache) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.URL.String() != c.url {
		return c.base.RoundTrip(req)
	}
	c.mu.Lock()
	if c.body != nil && time.Since(c.fetched) < jwksCacheTTL {
		body := c.body
		c.mu.Unlock()
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(string(body))), Request: req}, nil
	}
	c.mu.Unlock()
	resp, err := c.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: issuer answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.body, c.fetched = body, time.Now()
	c.mu.Unlock()
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(string(body))), Request: req}, nil
}

// bust drops the cached keys so the next verification fetches them, at most
// once per jwksBustEvery. It reports whether it did.
func (c *jwksCache) bust() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.busted) < jwksBustEvery {
		return false
	}
	c.body, c.busted = nil, time.Now()
	return true
}

// appOIDCSet is every trusted issuer's verifier, in configuration order
// (Phase 314). Each keeps its own key cache, so one issuer's rotation or
// outage never touches another's.
type appOIDCSet struct {
	issuers []*appOIDCState
}

// newAppOIDC builds the verifiers, or nil when workload identity is not
// configured.
func newAppOIDC(cfg *AppOIDC) *appOIDCSet {
	if cfg == nil || strings.TrimSpace(cfg.Issuer) == "" {
		return nil
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	set := &appOIDCSet{}
	for _, iss := range strings.Split(cfg.Issuer, ",") {
		if iss = strings.TrimSpace(iss); iss == "" {
			continue
		}
		one := *cfg
		one.Issuer = iss
		st := &appOIDCState{cfg: one, hc: hc}
		if !strings.Contains(cfg.Issuer, ",") {
			st.jwksURL = cfg.JWKSURL // a fixed key address belongs to a single issuer
		}
		set.issuers = append(set.issuers, st)
	}
	return set
}

// first is the issuer a binding without one belongs to.
func (o *appOIDCSet) first() string { return o.issuers[0].cfg.Issuer }

// names lists the trusted issuers, in order.
func (o *appOIDCSet) names() []string {
	out := make([]string, len(o.issuers))
	for i, st := range o.issuers {
		out[i] = st.cfg.Issuer
	}
	return out
}

// state returns the verifier for exactly this issuer, or nil.
func (o *appOIDCSet) state(iss string) *appOIDCState {
	for _, st := range o.issuers {
		if st.cfg.Issuer == iss {
			return st
		}
	}
	return nil
}

// issuerOf is the issuer an application is bound under: its own, or — for a
// binding made before there could be several — the first configured.
func (o *appOIDCSet) issuerOf(a store.AppKey) string {
	if a.OIDCIssuer != "" {
		return a.OIDCIssuer
	}
	return o.first()
}

// unverifiedIssuer reads a JWT's `iss` WITHOUT verifying anything. It only
// chooses which of the configured verifiers to try: the signature must then
// verify with THAT issuer's keys, and `iss` is compared again afterwards. A
// token cannot name a verifier that is not configured.
func unverifiedIssuer(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return ""
	}
	return c.Iss
}

// client returns the JWKS address and an HTTP client that caches it,
// discovering the address from the issuer on first use when none was
// configured.
func (o *appOIDCState) client(ctx context.Context) (string, *http.Client, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.jwksURL == "" {
		_, _, jwks, err := oidc.Discover(ctx, o.hc, o.cfg.Issuer)
		if err != nil || jwks == "" {
			return "", nil, fmt.Errorf("issuer discovery failed: %w", errOrEmpty(err))
		}
		o.jwksURL = jwks
	}
	if o.cache == nil {
		base := o.hc.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		o.cache = &jwksCache{base: base, url: o.jwksURL}
	}
	return o.jwksURL, &http.Client{Transport: o.cache, Timeout: o.hc.Timeout}, nil
}

// errOrEmpty gives a nil discovery error (a document with no jwks_uri) a name.
func errOrEmpty(err error) error {
	if err != nil {
		return err
	}
	return errors.New("the discovery document names no jwks_uri")
}

// errAppOIDC is why a workload token was refused. The text goes to the server
// log, never to the caller: an unauthenticated party learns only "invalid".
type errAppOIDC string

// Error renders the reason.
func (e errAppOIDC) Error() string { return string(e) }

// looksLikeJWT reports whether a bearer credential is shaped like a JWT.
// Application keys are `pamt_` plus hex and contain no dot, so the two kinds
// of credential cannot be confused.
func looksLikeJWT(tok string) bool { return strings.Count(tok, ".") == 2 }

// appFromOIDC verifies a workload's OIDC token and returns the application
// bound to its subject.
func (s *Server) appFromOIDC(ctx context.Context, token string) (*store.AppKey, error) {
	o := s.appOIDC.state(unverifiedIssuer(token))
	if o == nil {
		return nil, errAppOIDC("the token's issuer is not a trusted one")
	}
	jwksURL, hc, err := o.client(ctx)
	if err != nil {
		return nil, err
	}
	var claims struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Nbf int64  `json:"nbf"`
	}
	verr := oidc.VerifyRS256(ctx, hc, jwksURL, token, o.cfg.Audience, &claims)
	if verr != nil && strings.Contains(verr.Error(), "no JWKS key") && o.cache.bust() {
		// Signed by a key the cached set does not have: the issuer may have
		// rotated. One fresh fetch, rate-limited, then the answer stands.
		verr = oidc.VerifyRS256(ctx, hc, jwksURL, token, o.cfg.Audience, &claims)
	}
	if verr != nil {
		return nil, errAppOIDC("token did not verify: " + verr.Error())
	}
	// Exact, after the signature: the same key set could in principle sign
	// for more than one issuer name, and only this one is trusted.
	if claims.Iss != o.cfg.Issuer {
		return nil, errAppOIDC("issuer is not the trusted one")
	}
	if claims.Nbf != 0 && time.Now().Before(time.Unix(claims.Nbf, 0).Add(-60*time.Second)) {
		return nil, errAppOIDC("token is not valid yet")
	}
	if claims.Sub == "" {
		return nil, errAppOIDC("token has no subject")
	}
	apps, err := s.store.ListAppKeys(ctx)
	if err != nil {
		return nil, err
	}
	for i := range apps {
		if apps[i].OIDCSubject == claims.Sub && s.appOIDC.issuerOf(apps[i]) == o.cfg.Issuer {
			if apps[i].Disabled {
				return nil, errAppOIDC("the application bound to this subject is disabled")
			}
			return &apps[i], nil
		}
	}
	return nil, errAppOIDC("no application is bound to this subject")
}

// validOIDCSubject reports whether s can be an application's bound subject:
// present, bounded, and free of whitespace and control characters. Subjects
// are opaque strings chosen by the issuer (`repo:org/name:ref:refs/heads/main`,
// a GUID, a service-account email), so nothing about their shape is assumed.
func validOIDCSubject(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// appAuthOIDCKey marks, in a request's context, that the application
// authenticated with a workload token rather than a key.
type appAuthOIDCKey struct{}

// appAuthedByOIDC reports whether this request's application authenticated
// with a workload token.
func appAuthedByOIDC(ctx context.Context) bool {
	v, _ := ctx.Value(appAuthOIDCKey{}).(bool)
	return v
}
