package jwtidtest

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The issuer as an OpenID provider (Phase 52): a discovery document, an
// authorization step a test performs for the human (SignIn, Refuse), and a
// token endpoint that holds the code to its client, its redirect URI and its
// PKCE challenge, spends it once, and answers an ID token carrying the
// request's nonce, signed by the issuer's own key so the verifier that holds
// its JWKS checks it.
type openID struct {
	mu        sync.Mutex
	on        bool
	client    string
	secret    string
	redirect  string
	codes     map[string]*grant
	idTweak   func(claims map[string]any)
	signer    *Issuer
	docTweak  func(doc map[string]any)
	exchanges atomic.Int64
	// iss: the provider says every authorization response names its issuer
	// (RFC 9207) and does name it (Phase 56).
	iss bool
	// bc is the provider's backchannel authentication (ciba.go, Phase 67).
	bc backchannel
}

type grant struct {
	sub, nonce, challenge, redirect string
	used                            bool
}

// OpenID turns the provider on for one registered client: clientID, its
// secret ("" for a public client, which authenticates with PKCE alone) and
// the one redirect URI it may use.
func (is *Issuer) OpenID(clientID, secret, redirectURI string) {
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	is.op.on, is.op.client, is.op.secret, is.op.redirect = true, clientID, secret, redirectURI
	is.op.codes = map[string]*grant{}
}

// TamperIDToken edits the claims of every ID token issued from now on (nil
// stops): a wrong audience, another nonce, another issuer.
func (is *Issuer) TamperIDToken(f func(claims map[string]any)) {
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	is.op.idTweak = f
}

// SignIDTokensWith signs the ID tokens with another issuer's key (nil: this
// one's again): a token the verifier must refuse whatever it claims.
func (is *Issuer) SignIDTokensWith(other *Issuer) {
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	is.op.signer = other
}

// TamperDiscovery edits the discovery document (nil stops).
func (is *Issuer) TamperDiscovery(f func(doc map[string]any)) {
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	is.op.docTweak = f
}

// NameIssuerInResponses makes the provider promise, in its discovery
// document, that every authorization response names its issuer (RFC 9207,
// authorization_response_iss_parameter_supported), and keep the promise.
func (is *Issuer) NameIssuerInResponses(on bool) {
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	is.op.iss = on
}

func (is *Issuer) response(v url.Values) url.Values {
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	if is.op.iss {
		v.Set("iss", is.URL)
	}
	return v
}

// Exchanges counts the token requests the provider answered with tokens.
func (is *Issuer) Exchanges() int64 { return is.op.exchanges.Load() }

// SignIn is the human signing in at the provider as sub and consenting: it
// checks the authorization request PAMvMCP built and returns the address the
// provider sends the browser back to, with a code and the state.
func (is *Issuer) SignIn(t *testing.T, authorizationURL, sub string) string {
	t.Helper()
	q, redirect := is.authorize(t, authorizationURL)
	code := b64rand()
	is.op.mu.Lock()
	is.op.codes[code] = &grant{sub: sub, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
	is.op.mu.Unlock()
	return redirect + "?" + is.response(url.Values{"code": {code}, "state": {q.Get("state")}}).Encode()
}

// Refuse is the human declining at the provider: the browser is sent back
// with an error and the state, and no code.
func (is *Issuer) Refuse(t *testing.T, authorizationURL string) string {
	t.Helper()
	q, redirect := is.authorize(t, authorizationURL)
	return redirect + "?" + is.response(url.Values{"error": {"access_denied"}, "state": {q.Get("state")}}).Encode()
}

func (is *Issuer) authorize(t *testing.T, raw string) (url.Values, string) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil || u.Scheme+"://"+u.Host+u.Path != is.URL+"/authorize" {
		t.Fatalf("jwtidtest: the browser was sent to %q, not this provider's authorization endpoint", raw)
	}
	q := u.Query()
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	switch {
	case !is.op.on:
		t.Fatal("jwtidtest: the OpenID provider is off")
	case q.Get("response_type") != "code":
		t.Fatalf("jwtidtest: response_type %q", q.Get("response_type"))
	case q.Get("client_id") != is.op.client:
		t.Fatalf("jwtidtest: unknown client %q", q.Get("client_id"))
	case q.Get("redirect_uri") != is.op.redirect:
		t.Fatalf("jwtidtest: redirect_uri %q is not the registered %q", q.Get("redirect_uri"), is.op.redirect)
	case !slices.Contains(strings.Fields(q.Get("scope")), "openid"):
		t.Fatalf("jwtidtest: scope %q does not ask for openid", q.Get("scope"))
	case q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "":
		t.Fatal("jwtidtest: no S256 code challenge")
	case q.Get("nonce") == "" || q.Get("state") == "":
		t.Fatal("jwtidtest: no nonce or no state")
	}
	return q, q.Get("redirect_uri")
}

func (is *Issuer) serveOpenID(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		is.op.mu.Lock()
		on, secret, tweak, iss, bc := is.op.on, is.op.secret, is.op.docTweak, is.op.iss, is.op.bc.on
		is.op.mu.Unlock()
		if !on {
			http.NotFound(w, nil)
			return
		}
		methods := []string{"none"}
		if secret != "" {
			methods = []string{"client_secret_basic", "client_secret_post"}
		}
		doc := map[string]any{
			"issuer": is.URL, "authorization_endpoint": is.URL + "/authorize", "token_endpoint": is.URL + "/token", "jwks_uri": is.JWKSURL(),
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
			"id_token_signing_alg_values_supported": []string{"ES256", "RS256", "EdDSA"},
			"code_challenge_methods_supported":      []string{"S256"}, "token_endpoint_auth_methods_supported": methods,
		}
		if iss {
			doc["authorization_response_iss_parameter_supported"] = true
		}
		if bc {
			doc["backchannel_authentication_endpoint"] = is.URL + "/bc-authorize"
			doc["backchannel_token_delivery_modes_supported"] = []string{"poll"}
			doc["grant_types_supported"] = []string{"authorization_code", cibaGrant}
		}
		if tweak != nil {
			tweak(doc)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("POST /token", is.token)
	mux.HandleFunc("POST /bc-authorize", is.backchannelAuth)
}

func (is *Issuer) token(w http.ResponseWriter, r *http.Request) {
	fail := func(status int, code string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
	}
	if err := r.ParseForm(); err != nil {
		fail(http.StatusBadRequest, "invalid_request")
		return
	}
	f := r.PostForm
	is.op.mu.Lock()
	defer is.op.mu.Unlock()
	if !is.op.on {
		fail(http.StatusNotFound, "invalid_request")
		return
	}
	// The client: a confidential one by HTTP Basic or in the body, a public
	// one by name alone.
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = f.Get("client_id"), f.Get("client_secret")
	}
	if id != is.op.client || subtle.ConstantTimeCompare([]byte(secret), []byte(is.op.secret)) != 1 {
		fail(http.StatusUnauthorized, "invalid_client")
		return
	}
	if f.Get("grant_type") == cibaGrant {
		is.backchannelToken(w, f)
		return
	}
	g, ok := is.op.codes[f.Get("code")]
	switch {
	case f.Get("grant_type") != "authorization_code":
		fail(http.StatusBadRequest, "unsupported_grant_type")
		return
	case !ok || g.used || f.Get("redirect_uri") != g.redirect:
		fail(http.StatusBadRequest, "invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(f.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		fail(http.StatusBadRequest, "invalid_grant")
		return
	}
	g.used = true
	now := time.Now()
	claims := map[string]any{"iss": is.URL, "sub": g.sub, "aud": is.op.client, "azp": is.op.client, "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "nonce": g.nonce}
	if is.op.idTweak != nil {
		is.op.idTweak(claims)
	}
	signer := is
	if is.op.signer != nil {
		signer = is.op.signer
	}
	idToken := signer.signNow("ES256", claims)
	is.op.exchanges.Add(1)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": b64rand(), "token_type": "Bearer", "expires_in": 300, "id_token": idToken})
}

// signNow signs claims with the issuer's current key of alg; the token
// endpoint has no *testing.T, so a failure panics.
func (is *Issuer) signNow(alg string, claims map[string]any) string {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.sign(panicT{}, alg, is.ecKid, claims)
}

func b64rand() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// panicT turns a signing failure inside a handler into a panic.
type panicT struct{}

func (panicT) Helper()                           {}
func (panicT) Fatal(args ...any)                 { panic(args) }
func (panicT) Fatalf(format string, args ...any) { panic(format) }
