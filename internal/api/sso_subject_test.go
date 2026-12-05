package api_test

import (
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// oidcSignIn walks one sign-in through the mock provider as the given subject
// under the given `preferred_username`, in a browser of its own, and returns
// what the callback sent back to the portal: pam_token, or pam_error.
func oidcSignIn(t *testing.T, srv *httptest.Server, box *tokenBox, key *rsa.PrivateKey, sub, name string) url.Values {
	t.Helper()
	client := noRedirect(srv)
	resp, err := client.Get(srv.URL + "/api/auth/oidc/start")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	authURL, _ := url.Parse(resp.Header.Get("Location"))
	box.set(signToken(t, key, map[string]any{
		"iss": oidcIssuer, "aud": "pam", "exp": time.Now().Add(time.Hour).Unix(),
		"nonce": authURL.Query().Get("nonce"), "sub": sub, "preferred_username": name,
		"roles": []string{"pam.admin"},
	}))
	resp, err = client.Get(srv.URL + "/api/auth/oidc/callback?code=abc&state=" + url.QueryEscape(authURL.Query().Get("state")))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	frag, _ := url.Parse(resp.Header.Get("Location"))
	vals, _ := url.ParseQuery(frag.Fragment)
	return vals
}

// TestAnOIDCNameBelongsToTheSubjectThatSignedInFirst proves finding DF closed
// for OIDC. PAMv1 names an OIDC user by `preferred_username`, which a provider
// need not keep unique and some let people edit; and the name is who the
// person is here, for grants, four-eyes and the audit trail. Before this, a
// second person who gave themselves a first person's name at the provider
// signed in as them. Now the first subject to sign in under a name holds it.
func TestAnOIDCNameBelongsToTheSubjectThatSignedInFirst(t *testing.T) {
	srv, box, key := oidcServer(t)

	if v := oidcSignIn(t, srv, box, key, "sub-alice", "alice@contoso.com"); v.Get("pam_token") == "" {
		t.Fatalf("the first sign-in under a name was refused: %v", v)
	}
	// Somebody else, the same name in other capitals.
	v := oidcSignIn(t, srv, box, key, "sub-mallory", "Alice@Contoso.com")
	if v.Get("pam_token") != "" {
		t.Fatal("a second subject signed in under a name another subject holds")
	}
	if v.Get("pam_error") != "name_taken" {
		t.Errorf("pam_error = %q, want name_taken", v.Get("pam_error"))
	}
	// The holder is not disturbed, and a rename at the provider gives the same
	// subject a second name without freeing the first.
	if v := oidcSignIn(t, srv, box, key, "sub-alice", "alice@contoso.com"); v.Get("pam_token") == "" {
		t.Fatalf("the holder was refused its own name: %v", v)
	}
	if v := oidcSignIn(t, srv, box, key, "sub-alice", "alice.smith@contoso.com"); v.Get("pam_token") == "" {
		t.Fatalf("the holder was refused a new name: %v", v)
	}
	if v := oidcSignIn(t, srv, box, key, "sub-mallory", "alice@contoso.com"); v.Get("pam_token") != "" {
		t.Fatal("the old name was freed by the holder's rename")
	}
	// A token with no subject names nobody.
	if v := oidcSignIn(t, srv, box, key, "", "nobody@contoso.com"); v.Get("pam_token") != "" {
		t.Fatal("an ID token without a sub signed somebody in")
	}

	// An administrator sees who holds what, and can release a name: an account
	// made again at the provider is a new subject, and only a person can say
	// it is the same human.
	var held []map[string]any
	status, data := do(t, srv, http.MethodGet, "/api/sso-subjects", testAPIKey, nil)
	if status != http.StatusOK {
		t.Fatalf("list: %d %s", status, data)
	}
	if err := json.Unmarshal(data, &held); err != nil {
		t.Fatalf("list: %v: %s", err, data)
	}
	if len(held) != 2 || held[0]["username"] != "alice@contoso.com" || held[0]["subject"] != "sub-alice" || held[0]["issuer"] != oidcIssuer {
		t.Fatalf("held names = %s; want alice@contoso.com and alice.smith@contoso.com, both sub-alice's", data)
	}
	if status, data := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/sso-subjects/%.0f", held[0]["id"]), testAPIKey, nil); status != http.StatusNoContent {
		t.Fatalf("release: %d %s", status, data)
	}
	if v := oidcSignIn(t, srv, box, key, "sub-mallory", "alice@contoso.com"); v.Get("pam_token") == "" {
		t.Fatalf("a released name was not given to the next subject: %v", v)
	}

	_, audit := do(t, srv, http.MethodGet, "/api/audit?limit=200", testAPIKey, nil)
	for _, want := range []string{"sso.subject_bound", "reason:name-held-by-another-subject", "sso.subject_released"} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("the audit trail has no %s", want)
		}
	}
	// A user without the capability to manage users sees none of it.
	userTok := seedUser(t, srv, "plain-user", "user")
	if status, _ := do(t, srv, http.MethodGet, "/api/sso-subjects", userTok, nil); status != http.StatusForbidden {
		t.Errorf("a plain user listed held names: %d", status)
	}
}
