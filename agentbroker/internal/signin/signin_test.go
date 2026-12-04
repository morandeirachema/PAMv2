package signin_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/oauthlogin"
	"github.com/morandeirachema/pamv2/agentbroker/internal/signin"
)

const redirect = "https://pam.example.test/api/signin/callback"

// rp is one provider with PAMvMCP registered at it, and the verifier that
// holds the provider's keys as the front door would.
type rp struct {
	op *jwtidtest.Issuer
	v  *jwtid.Verifier
	c  jwtid.SignInClient
}

func newRP(t *testing.T, secret string) *rp {
	t.Helper()
	op := jwtidtest.New(t, "pamvmcp")
	op.OpenID("pamvmcp-signin", secret, redirect)
	si := &jwtid.SignIn{ClientID: "pamvmcp-signin"}
	if secret != "" {
		f := t.TempDir() + "/secret"
		if err := writeFile(f, secret+"\n"); err != nil {
			t.Fatal(err)
		}
		si.ClientSecretFile = f
	}
	v, err := jwtid.New([]jwtid.Issuer{{Issuer: op.URL, JWKSURL: op.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser, SignIn: si}})
	if err != nil {
		t.Fatal(err)
	}
	c, ok := v.SignIn(op.URL)
	if !ok {
		t.Fatal("no sign-in client")
	}
	return &rp{op: op, v: v, c: c}
}

// signIn runs the whole flow for sub and returns what the verifier made of
// the ID token.
func (r *rp) signIn(t *testing.T, sub string) (string, error) {
	t.Helper()
	ctx := context.Background()
	p, err := signin.Discover(ctx, r.c)
	if err != nil {
		t.Fatal(err)
	}
	verifier, nonce := oauthlogin.NewVerifier(), "nonce-of-this-sign-in"
	auth, err := signin.AuthorizationURL(p, r.c.ClientID, redirect, "state-1", oauthlogin.Challenge(verifier), nonce)
	if err != nil {
		t.Fatal(err)
	}
	back, _ := url.Parse(r.op.SignIn(t, auth, sub))
	idToken, err := signin.Exchange(ctx, r.c, p, back.Query().Get("code"), verifier, redirect)
	if err != nil {
		t.Fatal(err)
	}
	return r.v.VerifyIDToken(ctx, idToken, r.c.Issuer, r.c.ClientID, nonce)
}

// TestSignInRoundTrip: a confidential and a public client each sign a human
// in, and the subject comes back from a verified ID token.
func TestSignInRoundTrip(t *testing.T) {
	for name, secret := range map[string]string{"confidential": "s3cret-of-the-client", "public": ""} {
		t.Run(name, func(t *testing.T) {
			r := newRP(t, secret)
			if r.c.ClientSecret != secret {
				t.Fatalf("the secret read from the file: %q", r.c.ClientSecret)
			}
			sub, err := r.signIn(t, "00u7f3a9-dana")
			if err != nil || sub != "00u7f3a9-dana" {
				t.Fatalf("signed in as %q: %v", sub, err)
			}
			if r.op.Exchanges() != 1 {
				t.Fatalf("%d exchanges", r.op.Exchanges())
			}
		})
	}
}

// TestIDTokenRefusals: an ID token that is not exactly this sign-in's is not
// a proof of anything, whoever signed it.
func TestIDTokenRefusals(t *testing.T) {
	stranger := jwtidtest.New(t, "pamvmcp")
	for name, tweak := range map[string]func(r *rp){
		"another audience": func(r *rp) { r.op.TamperIDToken(func(c map[string]any) { c["aud"] = "someone-else" }) },
		"another nonce":    func(r *rp) { r.op.TamperIDToken(func(c map[string]any) { c["nonce"] = "a-replayed-one" }) },
		"no nonce":         func(r *rp) { r.op.TamperIDToken(func(c map[string]any) { delete(c, "nonce") }) },
		"another azp":      func(r *rp) { r.op.TamperIDToken(func(c map[string]any) { c["azp"] = "another-client" }) },
		"several audiences, no azp": func(r *rp) {
			r.op.TamperIDToken(func(c map[string]any) { c["aud"] = []string{"pamvmcp-signin", "x"}; delete(c, "azp") })
		},
		"another issuer": func(r *rp) { r.op.TamperIDToken(func(c map[string]any) { c["iss"] = stranger.URL }) },
		"expired": func(r *rp) {
			r.op.TamperIDToken(func(c map[string]any) { c["exp"] = time.Now().Add(-5 * time.Minute).Unix() })
		},
		"no issue time": func(r *rp) { r.op.TamperIDToken(func(c map[string]any) { delete(c, "iat") }) },
		"issued in the future": func(r *rp) {
			r.op.TamperIDToken(func(c map[string]any) { c["iat"] = time.Now().Add(time.Hour).Unix() })
		},
		"no subject":          func(r *rp) { r.op.TamperIDToken(func(c map[string]any) { c["sub"] = "" }) },
		"a control character": func(r *rp) { r.op.TamperIDToken(func(c map[string]any) { c["sub"] = "dana\nrole:admin" }) },
		"another key":         func(r *rp) { r.op.SignIDTokensWith(stranger) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRP(t, "s3cret-of-the-client")
			tweak(r)
			if sub, err := r.signIn(t, "00u7f3a9-dana"); err == nil || !errors.Is(err, jwtid.ErrInvalid) {
				t.Fatalf("accepted as %q: %v", sub, err)
			}
		})
	}
	// The ID token is checked against the issuer it was asked of, not the
	// one it names: a token from a trusted issuer is not another's proof.
	r := newRP(t, "")
	other := newRP(t, "")
	ctx := context.Background()
	p, _ := signin.Discover(ctx, other.c)
	verifier := oauthlogin.NewVerifier()
	auth, _ := signin.AuthorizationURL(p, other.c.ClientID, redirect, "s", oauthlogin.Challenge(verifier), "n")
	back, _ := url.Parse(other.op.SignIn(t, auth, "dana"))
	idToken, err := signin.Exchange(ctx, other.c, p, back.Query().Get("code"), verifier, redirect)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.v.VerifyIDToken(ctx, idToken, r.c.Issuer, r.c.ClientID, "n"); err == nil {
		t.Fatal("another provider's ID token proved a subject here")
	}
	// Even when PAMvMCP trusts both providers: the token is other's, and
	// other's subjects are not r's, though both clients share one name.
	both, err := jwtid.New([]jwtid.Issuer{
		{Issuer: r.op.URL, JWKSURL: r.op.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser, SignIn: &jwtid.SignIn{ClientID: "pamvmcp-signin"}},
		{Issuer: other.op.URL, JWKSURL: other.op.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser, SignIn: &jwtid.SignIn{ClientID: "pamvmcp-signin"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sub, err := both.VerifyIDToken(ctx, idToken, other.c.Issuer, other.c.ClientID, "n"); err != nil || sub != "dana" {
		t.Fatalf("other's token for other: %q %v", sub, err)
	}
	if _, err := both.VerifyIDToken(ctx, idToken, r.c.Issuer, r.c.ClientID, "n"); err == nil {
		t.Fatal("a trusted provider's ID token proved a subject at another trusted provider")
	}
}

// TestDiscoveryRefusals: a document PAMvMCP would not trust its endpoints
// from is refused before anyone is sent anywhere.
func TestDiscoveryRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		secret string
		tweak  func(map[string]any)
		want   string
	}{
		"for another issuer":       {"s", func(d map[string]any) { d["issuer"] = "https://login.example.com" }, "is for issuer"},
		"no token endpoint":        {"s", func(d map[string]any) { delete(d, "token_endpoint") }, "no usable"},
		"a plaintext endpoint":     {"s", func(d map[string]any) { d["authorization_endpoint"] = "http://login.example.com/authorize" }, "no usable"},
		"no code flow":             {"s", func(d map[string]any) { d["response_types_supported"] = []string{"id_token"} }, "code flow"},
		"PKCE without S256":        {"s", func(d map[string]any) { d["code_challenge_methods_supported"] = []string{"plain"} }, "S256"},
		"a public client, no PKCE": {"", func(d map[string]any) { delete(d, "code_challenge_methods_supported") }, "S256"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRP(t, c.secret)
			r.op.TamperDiscovery(c.tweak)
			if _, err := signin.Discover(context.Background(), r.c); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("discovery: %v, want %q", err, c.want)
			}
		})
	}
	// A confidential client may sign in at a provider that does not list
	// PKCE: the secret binds the code to it.
	r := newRP(t, "s3cret-of-the-client")
	r.op.TamperDiscovery(func(d map[string]any) { delete(d, "code_challenge_methods_supported") })
	if _, err := signin.Discover(context.Background(), r.c); err != nil {
		t.Fatal(err)
	}
}

// TestExchangeRefusals: a code is spent once, by its own verifier and its
// own client, and no error carries the code, the verifier or the secret.
func TestExchangeRefusals(t *testing.T) {
	r := newRP(t, "s3cret-of-the-client")
	ctx := context.Background()
	p, err := signin.Discover(ctx, r.c)
	if err != nil {
		t.Fatal(err)
	}
	verifier := oauthlogin.NewVerifier()
	auth, _ := signin.AuthorizationURL(p, r.c.ClientID, redirect, "s", oauthlogin.Challenge(verifier), "n")
	code := func() string {
		back, _ := url.Parse(r.op.SignIn(t, auth, "dana"))
		return back.Query().Get("code")
	}
	clean := func(err error, secrets ...string) {
		t.Helper()
		if err == nil {
			t.Fatal("accepted")
		}
		for _, s := range append(secrets, verifier, r.c.ClientSecret) {
			if strings.Contains(err.Error(), s) {
				t.Fatalf("the error carries a secret: %v", err)
			}
		}
	}
	c1 := code()
	_, err = signin.Exchange(ctx, r.c, p, c1, oauthlogin.NewVerifier(), redirect)
	clean(err, c1)
	c2 := code()
	if _, err := signin.Exchange(ctx, r.c, p, c2, verifier, redirect); err != nil {
		t.Fatal(err)
	}
	_, err = signin.Exchange(ctx, r.c, p, c2, verifier, redirect)
	clean(err, c2)
	wrong := r.c
	wrong.ClientSecret = "not-the-secret"
	c3 := code()
	_, err = signin.Exchange(ctx, wrong, p, c3, verifier, redirect)
	clean(err, c3, "not-the-secret")
	_, err = signin.Exchange(ctx, r.c, p, code(), verifier, "https://elsewhere.example/cb")
	clean(err)
}

// TestSignInDeclaration: what an issuers file may say about sign-in.
func TestSignInDeclaration(t *testing.T) {
	base := func() jwtid.Issuer {
		return jwtid.Issuer{Issuer: "https://login.example.com", JWKSURL: "https://login.example.com/jwks", Audience: "pamvmcp", Delegation: jwtid.DelegationUser, SignIn: &jwtid.SignIn{ClientID: "pamvmcp"}}
	}
	for name, c := range map[string]struct {
		edit func(*jwtid.Issuer)
		want string
	}{
		"an agents' own issuer":    {func(is *jwtid.Issuer) { is.Delegation = "" }, "delegation: user"},
		"no client":                {func(is *jwtid.Issuer) { is.SignIn.ClientID = "" }, "client_id"},
		"approvers misspelt":       {func(is *jwtid.Issuer) { is.SignIn.Approvers = "proved" }, "approvers"},
		"an issuer that is no URL": {func(is *jwtid.Issuer) { is.Issuer = "login.example.com" }, "https URL"},
		"a plaintext issuer":       {func(is *jwtid.Issuer) { is.Issuer = "http://login.example.com" }, "https URL"},
		"a secret file missing":    {func(is *jwtid.Issuer) { is.SignIn.ClientSecretFile = "/nonexistent/secret" }, "client_secret_file"},
	} {
		is := base()
		c.edit(&is)
		if _, err := jwtid.New([]jwtid.Issuer{is}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	f := t.TempDir() + "/empty"
	if err := writeFile(f, "\n"); err != nil {
		t.Fatal(err)
	}
	is := base()
	is.SignIn.ClientSecretFile = f
	if _, err := jwtid.New([]jwtid.Issuer{is}); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("an empty secret file: %v", err)
	}
	is = base()
	is.SignIn.Approvers = jwtid.ApproversProven
	v, err := jwtid.New([]jwtid.Issuer{is, {Issuer: "https://k8s.example", JWKSURL: "https://k8s.example/jwks", Audience: "pamvmcp", Delegation: jwtid.DelegationUser}})
	if err != nil {
		t.Fatal(err)
	}
	if got := v.SignInIssuers(); len(got) != 1 || got[0] != is.Issuer || !v.ApproversProven(is.Issuer) || v.ApproversProven("https://k8s.example") {
		t.Fatalf("sign-in issuers %v", got)
	}
	if _, ok := v.SignIn("https://k8s.example"); ok {
		t.Fatal("an issuer without signin has a sign-in client")
	}
	doc := strings.NewReader("issuers:\n  - issuer: https://login.example.com\n    jwks_url: https://login.example.com/jwks\n    audience: pamvmcp\n    delegation: user\n    signin:\n      client_id: pamvmcp\n      approvers: proven\n")
	parsed, err := jwtid.ParseIssuers(doc)
	if err != nil || parsed[0].SignIn == nil || parsed[0].SignIn.ClientID != "pamvmcp" || parsed[0].SignIn.Approvers != "proven" {
		t.Fatalf("parsed %+v %v", parsed, err)
	}
}
