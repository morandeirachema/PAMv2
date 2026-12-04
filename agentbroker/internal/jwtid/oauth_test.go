package jwtid_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
)

// Phase 28: with a resource required, a token must name it in `aud` beside the
// issuer's audience (RFC 8707); the scope claim is read in both forms, and the
// issuer's scope policy travels with the claims.
func TestResourceAudienceAndScopes(t *testing.T) {
	const resource = "https://pam.example.com/mcp"
	is := jwtidtest.New(t, "pamvmcp")
	v := newVerifier(t, is).RequireAudience(resource)
	if v.Resource() != resource {
		t.Fatalf("Resource() = %q", v.Resource())
	}
	ctx := context.Background()

	// The issuer's audience alone is no longer enough.
	if _, err := v.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a"})); !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), "resource") {
		t.Fatalf("token without the resource accepted: %v", err)
	}
	// Nor the resource alone: the issuer's audience still binds the token to PAMvMCP.
	if _, err := v.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a", Aud: resource})); !errors.Is(err, jwtid.ErrInvalid) {
		t.Fatalf("token without the issuer audience accepted: %v", err)
	}
	// Both, as an array, verify; the scope string is split, sorted and deduplicated.
	c, err := v.Verify(ctx, is.Token(t, "ES256", jwtidtest.Claims{Sub: "a", Aud: []string{"pamvmcp", resource},
		Extra: map[string]any{"scope": "pam:tools pam:inventory pam:tools"}}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Scopes, []string{"pam:inventory", "pam:tools"}) || !c.ScopesEnforced {
		t.Fatalf("scopes %v enforced %v", c.Scopes, c.ScopesEnforced)
	}
	// The `scp` array form is accepted when there is no `scope` string.
	c, err = v.Verify(ctx, is.Token(t, "EdDSA", jwtidtest.Claims{Sub: "a", Aud: []string{"pamvmcp", resource},
		Extra: map[string]any{"scp": []string{"pam:inventory"}}}))
	if err != nil || !slices.Equal(c.Scopes, []string{"pam:inventory"}) {
		t.Fatalf("scp form: %v %v", c.Scopes, err)
	}
	// No scope at all is nil, not an empty set: the caller decides what that means.
	c, err = v.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a", Aud: []string{"pamvmcp", resource}}))
	if err != nil || c.Scopes != nil {
		t.Fatalf("scope-less token: %v %v", c.Scopes, err)
	}

	// Without RequireAudience nothing changes (Phase 26 behaviour).
	plain := newVerifier(t, is).RequireAudience("")
	if plain.Resource() != "" {
		t.Fatal("an empty resource must leave the verifier unconfigured")
	}
	if _, err := plain.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a"})); err != nil {
		t.Fatalf("plain verifier: %v", err)
	}

	// An issuer that ignores scopes says so in the claims.
	ign, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: is.Audience, Scopes: jwtid.ScopesIgnore}})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := ign.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a"})); err != nil || c.ScopesEnforced {
		t.Fatalf("ignore issuer: enforced=%v err=%v", c.ScopesEnforced, err)
	}
}

// The issuers file accepts `scopes: enforce | ignore` and refuses anything else.
func TestIssuersFileScopesFlag(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	dir := t.TempDir()
	write := func(flag string) string {
		file := filepath.Join(dir, "issuers-"+flag+".yaml")
		body := "issuers:\n  - issuer: " + is.URL + "\n    jwks_url: " + is.JWKSURL() + "\n    audience: pamvmcp\n    scopes: " + flag + "\n"
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	for _, ok := range []string{"enforce", "ignore"} {
		issuers, err := jwtid.LoadIssuers(write(ok))
		if err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
		if _, err := jwtid.New(issuers); err != nil {
			t.Fatalf("%s: %v", ok, err)
		}
		if issuers[0].EnforcesScopes() != (ok == "enforce") {
			t.Fatalf("%s: EnforcesScopes %v", ok, issuers[0].EnforcesScopes())
		}
	}
	issuers, err := jwtid.LoadIssuers(write("sometimes"))
	if err == nil {
		_, err = jwtid.New(issuers)
	}
	if err == nil || !strings.Contains(err.Error(), "scopes must be") {
		t.Fatalf("unknown scopes value accepted: %v", err)
	}
}
