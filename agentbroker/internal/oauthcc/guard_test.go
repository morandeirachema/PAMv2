package oauthcc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/netguard"
)

// TestNamedEndpointsAreGuarded (Phase 63): the three requests a login makes
// of endpoints its authorization server named (the code exchange, the
// refresh, the revocation) go nowhere inside that nobody vouched for, and
// nothing is sent to an endpoint that is refused. The client-credentials
// mint, whose token URL the operator configured, is not held to it.
func TestNamedEndpointsAreGuarded(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok-0123456789","refresh_token":"rt-0123456789","token_type":"Bearer","expires_in":3600}`))
	}))
	defer srv.Close()
	m := New(Config{AllowHTTP: true})
	c := Client{ID: "client", Secret: "s3cret-value-0123456789", Method: AuthBasic}
	// A login whose target is on the public internet, and one whose target
	// is on loopback beside this endpoint.
	public := netguard.WithHome(context.Background(), "https://mcp.example.com/mcp")
	beside := netguard.WithHome(context.Background(), srv.URL)

	legs := map[string]func(ctx context.Context) error{
		"the code exchange": func(ctx context.Context) error {
			_, err := m.Exchange(ctx, "k", srv.URL+"/token", c, "code-0123456789", "verifier-0123456789", "https://pam.example/cb", "")
			return err
		},
		"the refresh": func(ctx context.Context) error {
			_, err := m.Refresh(ctx, "k", srv.URL+"/token", c, "rt-presented-0123456789", "", "")
			return err
		},
		"the revocation": func(ctx context.Context) error {
			return m.Revoke(ctx, srv.URL+"/revoke", c, "rt-presented-0123456789")
		},
	}
	for name, leg := range legs {
		for where, ctx := range map[string]context.Context{"a public target": public, "no target": context.Background()} {
			err := leg(ctx)
			if err == nil || !strings.Contains(err.Error(), "loopback address") || !strings.Contains(err.Error(), "PAM_OAUTH_PRIVATE_HOSTS") {
				t.Errorf("%s for %s: %v, want the guard's refusal", name, where, err)
			}
			// What the refusal says carries nothing that was to be presented.
			for _, secret := range []string{c.Secret, "code-0123456789", "verifier-0123456789", "rt-presented-0123456789"} {
				if err != nil && strings.Contains(err.Error(), secret) {
					t.Errorf("%s: the refusal carries %q", name, secret)
				}
			}
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d requests reached an endpoint that was refused", hits.Load())
	}
	for name, leg := range legs {
		if err := leg(beside); err != nil {
			t.Errorf("%s for a target beside the endpoint: %v", name, err)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("%d requests for three allowed legs", hits.Load())
	}
	// A host the operator listed is reached whatever the target is.
	listed := New(Config{AllowHTTP: true, Guard: netguard.New([]string{"127.0.0.1"})})
	if _, err := listed.Refresh(public, "k2", srv.URL+"/token", c, "rt-presented-0123456789", "", ""); err != nil || hits.Load() != 4 {
		t.Fatalf("a listed endpoint: %v, %d requests", err, hits.Load())
	}
	// The operator's own token URL is theirs to point anywhere.
	if _, err := m.TokenAs(context.Background(), "k3", srv.URL+"/token", c, ""); err != nil || hits.Load() != 5 {
		t.Fatalf("a client-credentials mint at the operator's own URL: %v, %d requests", err, hits.Load())
	}
}

// TestTokenAsAKeyedClient (Phase 63): a client-credentials mint by a client
// that holds no secret presents an assertion made for the server it names,
// fresh for each request, and no Authorization header.
func TestTokenAsAKeyedClient(t *testing.T) {
	var forms []map[string]string
	var authorization []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form := map[string]string{}
		for k := range r.PostForm {
			form[k] = r.PostForm.Get(k)
		}
		forms = append(forms, form)
		authorization = append(authorization, r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok-keyed-0123456789","token_type":"Bearer","expires_in":1}`))
	}))
	defer srv.Close()
	m := New(Config{AllowHTTP: true})
	n := 0
	var audiences []string
	c := Client{ID: "pam-gateway", Method: AuthPrivateKeyJWT, Issuer: "https://as.example", Assert: func(audience string) (string, error) {
		n++
		audiences = append(audiences, audience)
		return "assertion-" + itoa(int64(n)), nil
	}}
	ctx := context.Background()
	for i := 0; i < 2; i++ { // one second of life is under the skew: nothing is cached
		if tok, err := m.TokenAs(ctx, "k", srv.URL+"/token", c, "mcp:tools"); err != nil || tok != "tok-keyed-0123456789" {
			t.Fatalf("mint %d: %q %v", i, tok, err)
		}
	}
	if len(forms) != 2 || forms[0]["client_assertion"] != "assertion-1" || forms[1]["client_assertion"] != "assertion-2" {
		t.Fatalf("the assertions presented: %v", forms)
	}
	for i, f := range forms {
		if f["grant_type"] != "client_credentials" || f["client_id"] != "pam-gateway" || f["scope"] != "mcp:tools" ||
			f["client_assertion_type"] != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || f["client_secret"] != "" || authorization[i] != "" {
			t.Fatalf("request %d: %v, Authorization %q", i, f, authorization[i])
		}
	}
	if strings.Join(audiences, "|") != "https://as.example|https://as.example" {
		t.Fatalf("assertions were made for %v", audiences)
	}
	// Without its key or its server's name it presents nothing.
	for name, broken := range map[string]Client{
		"no key":    {ID: "pam-gateway", Method: AuthPrivateKeyJWT, Issuer: "https://as.example"},
		"no issuer": {ID: "pam-gateway", Method: AuthPrivateKeyJWT, Assert: c.Assert},
		"a key that cannot sign": {ID: "pam-gateway", Method: AuthPrivateKeyJWT, Issuer: "https://as.example", Assert: func(string) (string, error) {
			return "", errors.New("custody is down")
		}},
		"no client id": {Method: AuthPrivateKeyJWT, Issuer: "https://as.example", Assert: c.Assert},
	} {
		if _, err := m.TokenAs(ctx, "k-"+name, srv.URL+"/token", broken, ""); err == nil {
			t.Errorf("%s: a token was minted", name)
		}
	}
	if len(forms) != 2 {
		t.Fatalf("a broken client reached the endpoint: %d requests", len(forms))
	}
}
