package ciba_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/ciba"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
)

const (
	clientID = "pamvmcp-signin"
	secret   = "the-client-secret-of-pamvmcp"
)

// rp is one provider that offers backchannel authentication, PAMvMCP
// registered at it, and the verifier that holds the provider's keys.
type rp struct {
	op *jwtidtest.Issuer
	v  *jwtid.Verifier
	c  jwtid.SignInClient
	p  *ciba.Provider
}

func declare(t *testing.T, op *jwtidtest.Issuer, bc *jwtid.Backchannel, withSecret bool) (*jwtid.Verifier, error) {
	t.Helper()
	si := &jwtid.SignIn{ClientID: clientID, Backchannel: bc}
	if withSecret {
		f := t.TempDir() + "/secret"
		if err := os.WriteFile(f, []byte(secret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		si.ClientSecretFile = f
	}
	return jwtid.New([]jwtid.Issuer{{Issuer: op.URL, JWKSURL: op.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser, SignIn: si}})
}

func newRP(t *testing.T, bc *jwtid.Backchannel) *rp {
	t.Helper()
	op := jwtidtest.New(t, "pamvmcp")
	op.OpenID(clientID, secret, "https://pam.example.test/api/signin/callback")
	op.Backchannel()
	v, err := declare(t, op, bc, true)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := v.SignIn(op.URL)
	if !ok || !c.Backchannel {
		t.Fatalf("no backchannel client: %+v", c)
	}
	p, err := ciba.Discover(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	return &rp{op: op, v: v, c: c, p: p}
}

func (r *rp) ask(t *testing.T, sub string) *ciba.Asked {
	t.Helper()
	a, err := ciba.Ask(context.Background(), r.c, r.p, sub, "PAMvMCP:1a2b3c4d:copilot:ssh_exec", 90*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (r *rp) poll(t *testing.T, id string) ciba.Answer {
	t.Helper()
	a, err := ciba.Poll(context.Background(), r.c, r.p, id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestBackchannelRoundTrip: a request names one human, in the form the
// issuer declares, and is polled until that human answers; the ID token is
// the provider's and says who answered; a request is redeemed once.
func TestBackchannelRoundTrip(t *testing.T) {
	r := newRP(t, &jwtid.Backchannel{})
	ctx := context.Background()
	since := time.Now().Add(-time.Second)
	a := r.ask(t, "bob")
	qs := r.op.Questions()
	if len(qs) != 1 || qs[0].ID != a.AuthReqID || qs[0].Hint != "bob" || qs[0].Subject != "bob" || qs[0].Binding != "PAMvMCP:1a2b3c4d:copilot:ssh_exec" || qs[0].RequestedExpiry != 90 {
		t.Fatalf("the request as the provider read it: %+v", qs)
	}
	// The provider keeps it 120s at most and was asked for 90; it named no
	// interval, so the specification's default holds.
	if a.ExpiresIn != 90*time.Second || a.Interval != ciba.DefaultInterval {
		t.Fatalf("the acknowledgement: %+v", a)
	}
	if got := r.poll(t, a.AuthReqID); got.Status != ciba.Pending {
		t.Fatalf("before the human answered: %+v", got)
	}
	r.op.SlowDown(1, 0)
	if got := r.poll(t, a.AuthReqID); got.Status != ciba.SlowDown || got.Interval != 0 {
		t.Fatalf("slow_down: %+v", got)
	}
	r.op.SlowDown(1, 12)
	if got := r.poll(t, a.AuthReqID); got.Status != ciba.SlowDown || got.Interval != 12*time.Second {
		t.Fatalf("slow_down that states an interval: %+v", got)
	}
	// A server fault says nothing of the request: it may be polled again.
	r.op.TokenEndpointDown(true)
	if _, err := ciba.Poll(ctx, r.c, r.p, a.AuthReqID); err == nil || strings.Contains(err.Error(), a.AuthReqID) || strings.Contains(err.Error(), secret) {
		t.Fatalf("a 503: %v", err)
	}
	r.op.TokenEndpointDown(false)
	r.op.Answer(t, a.AuthReqID)
	got := r.poll(t, a.AuthReqID)
	if got.Status != ciba.Answered || got.IDToken == "" {
		t.Fatalf("once answered: %+v", got)
	}
	sub, err := r.v.VerifyBackchannelIDToken(ctx, got.IDToken, r.op.URL, clientID, a.AuthReqID, since)
	if err != nil || sub != "bob" {
		t.Fatalf("the ID token: %q %v", sub, err)
	}
	// Redeemed once: the next poll is told the request is over.
	if again := r.poll(t, a.AuthReqID); again.Status != ciba.Over || again.Code != "invalid_grant" {
		t.Fatalf("a second redemption: %+v", again)
	}

	// The human refuses; the request lapses; a request the provider never
	// made; none at all.
	b := r.ask(t, "carol")
	r.op.Decline(t, b.AuthReqID)
	if got := r.poll(t, b.AuthReqID); got.Status != ciba.Declined || got.Code != "access_denied" {
		t.Fatalf("declined: %+v", got)
	}
	c := r.ask(t, "dave")
	r.op.Lapse(t, c.AuthReqID)
	if got := r.poll(t, c.AuthReqID); got.Status != ciba.Over || got.Code != "expired_token" {
		t.Fatalf("lapsed: %+v", got)
	}
	if got := r.poll(t, "never-issued"); got.Status != ciba.Over || got.Code != "invalid_grant" {
		t.Fatalf("an unknown request: %+v", got)
	}
	for _, bad := range []string{"", "has space", "semi;colon", strings.Repeat("a", 1025)} {
		before := len(r.op.Questions())
		if got := r.poll(t, bad); got.Status != ciba.Over || got.Code != "no-auth-req-id" || len(r.op.Questions()) != before {
			t.Fatalf("auth_req_id %q: %+v", bad, got)
		}
	}
	// The interval the provider names is the one kept, within bounds.
	r.op.SetInterval(7)
	if a := r.ask(t, "erin"); a.Interval != 7*time.Second {
		t.Fatalf("a named interval: %+v", a)
	}
	r.op.SetInterval(100000)
	if a := r.ask(t, "erin"); a.Interval != ciba.MaxInterval {
		t.Fatalf("an interval out of bounds: %+v", a)
	}
}

// TestHintForms: the provider is told whom to ask in the form the issuer
// declares, and nobody is asked for nobody.
func TestHintForms(t *testing.T) {
	r := newRP(t, &jwtid.Backchannel{Hint: jwtid.HintIssSub, ExpirySeconds: 120})
	if r.c.BackchannelExpiry != 2*time.Minute {
		t.Fatalf("the declared expiry: %v", r.c.BackchannelExpiry)
	}
	a := r.ask(t, `auth0|"bob"`)
	var hint map[string]string
	q := r.op.Questions()[0]
	if err := json.Unmarshal([]byte(q.Hint), &hint); err != nil || len(hint) != 3 || hint["format"] != "iss_sub" || hint["iss"] != r.op.URL || hint["sub"] != `auth0|"bob"` || q.Subject != `auth0|"bob"` {
		t.Fatalf("the iss_sub hint: %q %v", q.Hint, err)
	}
	r.op.Answer(t, a.AuthReqID)
	if got := r.poll(t, a.AuthReqID); got.Status != ciba.Answered {
		t.Fatalf("answered: %+v", got)
	}
	if _, err := ciba.Ask(context.Background(), r.c, r.p, "", "x", time.Minute); err == nil || len(r.op.Questions()) != 1 {
		t.Fatalf("a request for nobody: %v", err)
	}
	plain := newRP(t, &jwtid.Backchannel{})
	if plain.c.BackchannelHint != jwtid.HintSubject || plain.c.BackchannelExpiry != jwtid.DefaultBackchannelExpiry {
		t.Fatalf("the defaults: %+v", plain.c)
	}
}

// TestAskRefusals: what a provider refuses is a Refused carrying its code;
// an acknowledgement out of the specification's form is none.
func TestAskRefusals(t *testing.T) {
	r := newRP(t, &jwtid.Backchannel{})
	ctx := context.Background()
	refused := func(name, code string, status int, err error) {
		t.Helper()
		var ref *ciba.Refused
		if !errors.As(err, &ref) || ref.Code != code || ref.Status != status {
			t.Errorf("%s: %v", name, err)
		}
	}
	r.op.UnknownUser("ghost")
	_, err := ciba.Ask(ctx, r.c, r.p, "ghost", "x", time.Minute)
	refused("a human the provider does not know", "unknown_user_id", 400, err)
	r.op.RefuseNextQuestion("invalid_binding_message")
	_, err = ciba.Ask(ctx, r.c, r.p, "bob", "x", time.Minute)
	refused("a binding message it will not show", "invalid_binding_message", 400, err)
	r.op.RefuseNextQuestion("access_denied")
	_, err = ciba.Ask(ctx, r.c, r.p, "bob", "x", time.Minute)
	refused("denied before anybody was asked", "access_denied", 403, err)
	wrong := r.c
	wrong.ClientSecret = "not-the-secret-of-the-client"
	_, err = ciba.Ask(ctx, wrong, r.p, "bob", "x", time.Minute)
	refused("a client the provider cannot authenticate", "invalid_client", 401, err)
	if err == nil || strings.Contains(err.Error(), wrong.ClientSecret) {
		t.Fatalf("the refusal carries the secret: %v", err)
	}
	if got, _ := ciba.Poll(ctx, wrong, r.p, "some-request"); got.Status != ciba.Over || got.Code != "invalid_client" {
		t.Fatalf("a poll by a client the provider cannot authenticate: %+v", got)
	}
	if n := len(r.op.Questions()); n != 0 {
		t.Fatalf("%d requests were acknowledged", n)
	}

	// Acknowledgements a provider must not send.
	var ack string
	status := http.StatusOK
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(ack))
	}))
	defer fake.Close()
	p := &ciba.Provider{Issuer: r.c.Issuer, Backchannel: fake.URL, Token: fake.URL}
	for name, body := range map[string]string{
		"no auth_req_id":                 `{"expires_in":120}`,
		"an auth_req_id with a space":    `{"auth_req_id":"a b","expires_in":120}`,
		"an auth_req_id with a slash":    `{"auth_req_id":"a/b","expires_in":120}`,
		"no expires_in":                  `{"auth_req_id":"abc"}`,
		"an expires_in of zero":          `{"auth_req_id":"abc","expires_in":0}`,
		"a negative expires_in":          `{"auth_req_id":"abc","expires_in":-5}`,
		"an expires_in that is a string": `{"auth_req_id":"abc","expires_in":"120"}`,
		"no JSON":                        `<html>`,
	} {
		ack = body
		if a, err := ciba.Ask(ctx, r.c, p, "bob", "x", time.Minute); err == nil {
			t.Errorf("%s was taken as an acknowledgement: %+v", name, a)
		}
	}
	ack = `{"auth_req_id":"abc.DEF-1_2","expires_in":30,"interval":0}`
	if a, err := ciba.Ask(ctx, r.c, p, "bob", "x", time.Minute); err != nil || a.AuthReqID != "abc.DEF-1_2" || a.ExpiresIn != 30*time.Second || a.Interval != time.Second {
		t.Fatalf("a good acknowledgement: %+v %v", a, err)
	}
	// A server fault at either endpoint is no refusal: it may mend.
	status, ack = http.StatusBadGateway, `{"error":"invalid_request"}`
	var ref *ciba.Refused
	if _, err := ciba.Ask(ctx, r.c, p, "bob", "x", time.Minute); err == nil || errors.As(err, &ref) {
		t.Fatalf("a 502 at the backchannel endpoint: %v", err)
	}
	if _, err := ciba.Poll(ctx, r.c, p, "abc"); err == nil {
		t.Fatal("a 502 at the token endpoint was read as an answer")
	}
	// A 200 with no ID token spends the request; a 400 that names no error
	// says nothing of it.
	status, ack = http.StatusOK, `{"access_token":"x"}`
	if got, err := ciba.Poll(ctx, r.c, p, "abc"); err != nil || got.Status != ciba.Over || got.Code != "no-id-token" {
		t.Fatalf("a 200 with no ID token: %+v %v", got, err)
	}
	status, ack = http.StatusBadRequest, `{}`
	if _, err := ciba.Poll(ctx, r.c, p, "abc"); err == nil {
		t.Fatal("a 400 with no error was read as an answer")
	}
}

// TestDiscoveryRefusals: the document must be the issuer's, name both
// endpoints and offer the poll mode.
func TestDiscoveryRefusals(t *testing.T) {
	r := newRP(t, &jwtid.Backchannel{})
	ctx := context.Background()
	for name, tamper := range map[string]func(doc map[string]any){
		"another issuer":            func(doc map[string]any) { doc["issuer"] = "https://evil.example" },
		"no backchannel endpoint":   func(doc map[string]any) { delete(doc, "backchannel_authentication_endpoint") },
		"a plain http endpoint":     func(doc map[string]any) { doc["backchannel_authentication_endpoint"] = "http://idp.example/bc" },
		"no token endpoint":         func(doc map[string]any) { delete(doc, "token_endpoint") },
		"no delivery modes":         func(doc map[string]any) { delete(doc, "backchannel_token_delivery_modes_supported") },
		"push and ping, never poll": func(doc map[string]any) { doc["backchannel_token_delivery_modes_supported"] = []string{"ping", "push"} },
	} {
		r.op.TamperDiscovery(tamper)
		if p, err := ciba.Discover(ctx, r.c); err == nil {
			t.Errorf("%s: discovered %+v", name, p)
		}
	}
	r.op.TamperDiscovery(nil)
	if p, err := ciba.Discover(ctx, r.c); err != nil || p.Backchannel != r.op.URL+"/bc-authorize" || p.Token != r.op.URL+"/token" {
		t.Fatalf("the document as it is: %+v %v", p, err)
	}
	// An issuer that declares no backchannel is asked nothing.
	off := r.c
	off.Backchannel = false
	if _, err := ciba.Discover(ctx, off); err == nil {
		t.Fatal("discovered for an issuer that declares no backchannel")
	}
}

// TestBackchannelIDTokenRefusals: the token that answers a request is held
// to its issuer, its client, its own time and the request it names.
func TestBackchannelIDTokenRefusals(t *testing.T) {
	r := newRP(t, &jwtid.Backchannel{})
	ctx := context.Background()
	other := jwtidtest.New(t, "pamvmcp")
	answer := func(t *testing.T) (string, string) {
		t.Helper()
		a := r.ask(t, "bob")
		r.op.Answer(t, a.AuthReqID)
		got := r.poll(t, a.AuthReqID)
		if got.Status != ciba.Answered {
			t.Fatalf("not answered: %+v", got)
		}
		return got.IDToken, a.AuthReqID
	}
	since := time.Now().Add(-time.Second)
	for name, tamper := range map[string]func(c map[string]any){
		"for another client":         func(c map[string]any) { c["aud"] = "another-client" },
		"issued to another client":   func(c map[string]any) { c["azp"] = "another-client" },
		"from another issuer":        func(c map[string]any) { c["iss"] = "https://evil.example" },
		"expired":                    func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"with no issue time":         func(c map[string]any) { delete(c, "iat") },
		"issued before the question": func(c map[string]any) { c["iat"] = time.Now().Add(-10 * time.Minute).Unix() },
		"for another request":        func(c map[string]any) { c[jwtid.AuthReqIDClaim] = "another-request" },
		"with no subject":            func(c map[string]any) { c["sub"] = "" },
	} {
		r.op.TamperIDToken(tamper)
		tok, id := answer(t)
		if sub, err := r.v.VerifyBackchannelIDToken(ctx, tok, r.op.URL, clientID, id, since); err == nil {
			t.Errorf("an ID token %s was accepted as %q", name, sub)
		}
	}
	r.op.TamperIDToken(nil)
	r.op.SignIDTokensWith(other)
	tok, id := answer(t)
	if _, err := r.v.VerifyBackchannelIDToken(ctx, tok, r.op.URL, clientID, id, since); err == nil {
		t.Fatal("an ID token signed by another issuer's key was accepted")
	}
	r.op.SignIDTokensWith(nil)
	// A good one; one that names no request, as poll mode allows; and the
	// things the caller must say.
	tok, id = answer(t)
	if sub, err := r.v.VerifyBackchannelIDToken(ctx, tok, r.op.URL, clientID, id, since); err != nil || sub != "bob" {
		t.Fatalf("a good ID token: %q %v", sub, err)
	}
	if _, err := r.v.VerifyBackchannelIDToken(ctx, tok, r.op.URL, clientID, "", since); err == nil {
		t.Fatal("a token that names its request was accepted for no request")
	}
	if _, err := r.v.VerifyBackchannelIDToken(ctx, tok, r.op.URL, clientID, id, time.Time{}); err == nil {
		t.Fatal("accepted with no moment the question was put")
	}
	if _, err := r.v.VerifyBackchannelIDToken(ctx, tok, r.op.URL, clientID, id, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("accepted for a question put after it was issued")
	}
	if _, err := r.v.VerifyBackchannelIDToken(ctx, tok, r.op.URL, "another-client", id, since); err == nil {
		t.Fatal("accepted for another client")
	}
	r.op.NameRequestInIDToken(false)
	tok, id = answer(t)
	if sub, err := r.v.VerifyBackchannelIDToken(ctx, tok, r.op.URL, clientID, id, since); err != nil || sub != "bob" {
		t.Fatalf("an ID token that names no request: %q %v", sub, err)
	}
	// A sign-in's verifier wants a nonce and takes none of these.
	if _, err := r.v.VerifyIDToken(ctx, tok, r.op.URL, clientID, "a-nonce"); err == nil {
		t.Fatal("a backchannel ID token was accepted as a sign-in's")
	}
}

// TestBackchannelDeclaration: only a confidential client may ask, and the
// settings are held to what they can be.
func TestBackchannelDeclaration(t *testing.T) {
	op := jwtidtest.New(t, "pamvmcp")
	if _, err := declare(t, op, &jwtid.Backchannel{}, false); err == nil || !strings.Contains(err.Error(), "client_secret_file") {
		t.Fatalf("a public client: %v", err)
	}
	for name, bc := range map[string]*jwtid.Backchannel{
		"an unknown hint":      {Hint: "email"},
		"a negative expiry":    {ExpirySeconds: -1},
		"an expiry of a month": {ExpirySeconds: 31 * 24 * 3600},
	} {
		if _, err := declare(t, op, bc, true); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	v, err := declare(t, op, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := v.SignIn(op.URL); c.Backchannel || len(v.BackchannelIssuers()) != 0 {
		t.Fatalf("an issuer that declares no backchannel: %+v", c)
	}
	v, err = declare(t, op, &jwtid.Backchannel{}, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.BackchannelIssuers(); len(got) != 1 || got[0] != op.URL {
		t.Fatalf("the backchannel issuers: %v", got)
	}
}

// TestBindingMessage: one alphabet every provider read accepts, bounded.
func TestBindingMessage(t *testing.T) {
	for _, c := range []struct {
		want  string
		parts []string
	}{
		{"PAMvMCP:1a2b3c4d:copilot:notes__query", []string{"PAMvMCP", "1a2b3c4d", "copilot", "notes__query"}},
		{"a.b:c.d:e.f.", []string{"a b", "c/d", "e\nf\x00"}},
		{"+-_.,:#", []string{"+-_.,:#"}},
		{"caf.:.", []string{"café", "✓"}},
		{"", nil},
	} {
		if got := ciba.BindingMessage(c.parts...); got != c.want {
			t.Errorf("%q: got %q, want %q", c.parts, got, c.want)
		}
	}
	if got := ciba.BindingMessage(strings.Repeat("a", 40), strings.Repeat("b", 40)); len(got) != ciba.MaxBinding || !strings.HasPrefix(got, strings.Repeat("a", 40)+":") {
		t.Fatalf("an over-long message: %q", got)
	}
}
