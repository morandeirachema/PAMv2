package api_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	crewjam "github.com/crewjam/saml"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// hostilePersonNames are names no person may have. The first two break the
// naming rule every created name is held to (Phase 77): a colon, or a control
// character, turns a name into fields of the audit rows that mention it. The
// rest are names PAMv1 itself acts under, in whatever capitals: a person
// called break-glass makes every row they cause read as the emergency key's.
var hostilePersonNames = []string{
	"mallory action:approved",
	"mallory\nactor=admin",
	"break-glass",
	"Break-Glass",
	"bootstrap-admin",
	"system",
	"system-analytics",
	"kek-rotation",
}

// TestASignInNameIsHeldToTheNamingRule proves a name that arrives by signing
// in is held to the rule a created name is. Phase 77 put that rule on every
// route that creates a name, and a directory, a RADIUS server or an identity
// provider hands PAMv1 a name without creating anything: until the 2026-12
// review the sign-in routes took whatever they were given, so the trail could
// be forged by whoever controls a display name at the provider.
func TestASignInNameIsHeldToTheNamingRule(t *testing.T) {
	for _, name := range hostilePersonNames {
		t.Run(name, func(t *testing.T) {
			srv, st := newTestServerAuthn(t, fakeAuthenticator{username: name, password: "pw", role: auth.RoleUser})
			status, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": name, "password": "pw"})
			if status == http.StatusCreated {
				t.Fatalf("signed in as %q: %s", name, body)
			}
			if status != http.StatusForbidden {
				t.Errorf("status %d, want 403 (%s)", status, body)
			}
			auditHas(t, st, "login.failed", "reason:invalid-name")
		})
	}
	// The contrast: an ordinary directory name still signs in.
	srv, _ := newTestServerAuthn(t, fakeAuthenticator{username: "CORP\\alice.o'neil", password: "pw", role: auth.RoleUser})
	if status, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "CORP\\alice.o'neil", "password": "pw"}); status != http.StatusCreated {
		t.Fatalf("an ordinary name was refused: %d %s", status, body)
	}
}

// TestNobodyIsCreatedUnderABuiltInActorsName is the same rule at the routes
// that create a person: the API, SCIM and the vendor route.
func TestNobodyIsCreatedUnderABuiltInActorsName(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{ScimEnabled: true})
	scimTok := mintScimKey(t, srv, "idp")
	for _, name := range []string{"break-glass", "Bootstrap-Admin", "system", "system-conjur", "relay", "unknown"} {
		if status, body := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": name, "role": "user"}); status != http.StatusUnprocessableEntity {
			t.Errorf("POST /api/users %q: status %d, want 422 (%s)", name, status, body)
		}
		if status, body := do(t, srv, http.MethodPost, "/api/vendors", testAPIKey, map[string]any{"username": name, "org": "acme"}); status != http.StatusUnprocessableEntity {
			t.Errorf("POST /api/vendors %q: status %d, want 422 (%s)", name, status, body)
		}
		if status, body := scimDo(t, srv, http.MethodPost, "/scim/v2/Users", scimTok, map[string]any{
			"userName": name,
		}); status != http.StatusBadRequest {
			t.Errorf("SCIM create %q: status %d, want 400 (%s)", name, status, body)
		}
	}
	// A name that only begins like one of them is somebody's.
	if status, body := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "systems-team", "role": "user"}); status != http.StatusCreated {
		t.Errorf("an ordinary name was refused: %d %s", status, body)
	}
}

// TestASingleSignOnNameIsHeldToTheNamingRule is the same refusal at the two
// routes where the name is a claim somebody else's server wrote: the OIDC
// callback (`preferred_username`, which OpenID Connect Core §5.1 tells a
// relying party not to treat as unique) and the SAML consumer.
func TestASingleSignOnNameIsHeldToTheNamingRule(t *testing.T) {
	for _, name := range []string{"Break-Glass", "mallory role:admin"} {
		t.Run("oidc "+name, func(t *testing.T) {
			srv, box, key := oidcServer(t)
			client := noRedirect(srv)
			resp, err := client.Get(srv.URL + "/api/auth/oidc/start")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			authURL, _ := url.Parse(resp.Header.Get("Location"))
			box.set(signToken(t, key, map[string]any{
				"iss": oidcIssuer, "aud": "pam", "exp": time.Now().Add(time.Hour).Unix(),
				"nonce": authURL.Query().Get("nonce"), "sub": "u1", "preferred_username": name,
				"roles": []string{"pam.admin"},
			}))
			resp, err = client.Get(srv.URL + "/api/auth/oidc/callback?code=abc&state=" + url.QueryEscape(authURL.Query().Get("state")))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			frag, _ := url.Parse(resp.Header.Get("Location"))
			vals, _ := url.ParseQuery(frag.Fragment)
			if vals.Get("pam_token") != "" {
				t.Fatalf("signed in as %q", name)
			}
			if vals.Get("pam_error") != "invalid_name" {
				t.Errorf("pam_error = %q, want invalid_name (%s)", vals.Get("pam_error"), resp.Header.Get("Location"))
			}
		})
		t.Run("saml "+name, func(t *testing.T) {
			srv, idp := samlServer(t)
			idp.SetSession(&crewjam.Session{
				ID: "s2", CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour), Index: "idx-2",
				NameID: name, UserName: name,
				CustomAttributes: []crewjam.Attribute{{
					Name:   "groups",
					Values: []crewjam.AttributeValue{{Type: "xs:string", Value: "pam-admins"}},
				}},
			})
			browser := newBrowser(srv)
			resp := idp.Login(t, samlStart(t, srv, idp, browser))
			vals := postACS(t, srv, browser, resp.SAMLResponse)
			if vals.Get("pam_token") != "" {
				t.Fatalf("signed in as %q", name)
			}
			if vals.Get("pam_error") != "invalid_name" {
				t.Errorf("pam_error = %q, want invalid_name", vals.Get("pam_error"))
			}
		})
	}
}
