package jwtid_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
)

// TestUserDelegation (Phase 47): an issuer declared `delegation: user` mints
// a human's tokens for an agent. The human is `sub`; the agent is the client
// the token was issued to, read from the signed claims in a fixed order, and
// a token that does not say is refused. An issuer not so declared is judged
// exactly as before, whatever its tokens hold under the same names.
func TestUserDelegation(t *testing.T) {
	users := jwtidtest.New(t, "pamvmcp")
	workloads := jwtidtest.New(t, "pamvmcp")
	v, err := jwtid.New([]jwtid.Issuer{
		{Issuer: users.URL, JWKSURL: users.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser},
		{Issuer: workloads.URL, JWKSURL: workloads.JWKSURL(), Audience: "pamvmcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !v.UserDelegation(users.URL) || v.UserDelegation(workloads.URL) || v.UserDelegation("https://stranger.example") || (*jwtid.Verifier)(nil).UserDelegation(users.URL) {
		t.Fatal("UserDelegation names the wrong issuers")
	}
	ctx := context.Background()
	token := func(sub string, extra map[string]any) string {
		return users.Token(t, "ES256", jwtidtest.Claims{Sub: sub, Extra: extra})
	}

	for name, c := range map[string]struct {
		sub          string
		extra        map[string]any
		client, user string
	}{
		"an access token (RFC 9068)":               {"alice", map[string]any{"client_id": "claude-code"}, "claude-code", "alice"},
		"an OpenID Connect token":                  {"alice", map[string]any{"azp": "claude-code"}, "claude-code", "alice"},
		"both, agreeing":                           {"alice", map[string]any{"client_id": "claude-code", "azp": "claude-code"}, "claude-code", "alice"},
		"a token exchange: the actor wins":         {"alice", map[string]any{"client_id": "web-frontend", "act": map[string]any{"sub": "sre-agent"}}, "sre-agent", "alice"},
		"a chain of actors: the outermost one":     {"alice", map[string]any{"act": map[string]any{"sub": "sre-agent", "act": map[string]any{"sub": "web-frontend"}}}, "sre-agent", "alice"},
		"a null act is no act":                     {"alice", map[string]any{"client_id": "claude-code", "act": nil}, "claude-code", "alice"},
		"the client's own token: nobody behind it": {"claude-code", map[string]any{"client_id": "claude-code"}, "claude-code", ""},
		"an e-mail as subject":                     {"alice@example.com", map[string]any{"client_id": "claude-code"}, "claude-code", "alice@example.com"},
		"a provider-prefixed subject":              {"auth0|6a1f \"x\"", map[string]any{"client_id": "claude-code"}, "claude-code", "auth0|6a1f \"x\""},
		"the longest subject OIDC allows":          {strings.Repeat("u", jwtid.MaxUserLen), map[string]any{"client_id": "claude-code"}, "claude-code", strings.Repeat("u", jwtid.MaxUserLen)},
	} {
		got, err := v.Verify(ctx, token(c.sub, c.extra))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !got.UserDelegation || got.Client != c.client || got.User != c.user || got.Subject != c.sub || got.Issuer != users.URL {
			t.Errorf("%s: client %q user %q subject %q, want client %q user %q", name, got.Client, got.User, got.Subject, c.client, c.user)
		}
	}

	for name, c := range map[string]struct {
		sub   string
		extra map[string]any
		why   string
	}{
		"no client at all":                   {"alice", nil, "names no client"},
		"an empty client":                    {"alice", map[string]any{"client_id": "", "azp": ""}, "names no client"},
		"client_id and azp disagree":         {"alice", map[string]any{"client_id": "claude-code", "azp": "cursor"}, "disagree"},
		"an act with no actor":               {"alice", map[string]any{"client_id": "claude-code", "act": map[string]any{}}, "act names no actor"},
		"an act that is not an object":       {"alice", map[string]any{"client_id": "claude-code", "act": "sre-agent"}, "act names no actor"},
		"a client that is not a string":      {"alice", map[string]any{"client_id": 7}, "client claims"},
		"a subject past the bound":           {strings.Repeat("u", jwtid.MaxUserLen+1), map[string]any{"client_id": "claude-code"}, "longer than"},
		"a control character in the subject": {"alice\nuser:\"mallory\"", map[string]any{"client_id": "claude-code"}, "control character"},
	} {
		_, err := v.Verify(ctx, token(c.sub, c.extra))
		if !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want a refusal saying %q", name, err, c.why)
		}
	}

	// The client claims under an issuer that mints agents' own tokens change
	// nothing: no client, no user, and shapes that the other issuer refuses
	// are not even looked at.
	for name, extra := range map[string]map[string]any{
		"none":                 nil,
		"a client":             {"client_id": "claude-code", "azp": "claude-code"},
		"clients that differ":  {"client_id": "claude-code", "azp": "cursor"},
		"claims of odd shapes": {"client_id": 7, "azp": []string{"x"}, "act": nil},
	} {
		got, err := v.Verify(ctx, workloads.Token(t, "EdDSA", jwtidtest.Claims{Sub: "system:serviceaccount:agents:deployer", Extra: extra}))
		if err != nil || got.UserDelegation || got.Client != "" || got.User != "" || got.Subject != "system:serviceaccount:agents:deployer" {
			t.Errorf("an agent's own token with %s: %+v %v", name, got, err)
		}
	}
	// An actor is another matter since Phase 62: the token says somebody else
	// presents it, so its subject is not the caller, and such an issuer binds
	// by the subject. Whatever shape the claim has.
	for name, act := range map[string]any{
		"an actor":           map[string]any{"sub": "sre-agent"},
		"an act of no shape": "sre-agent",
		"an empty act":       map[string]any{},
	} {
		_, err := v.Verify(ctx, workloads.Token(t, "EdDSA", jwtidtest.Claims{Sub: "system:serviceaccount:agents:deployer", Extra: map[string]any{"act": act}}))
		if !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), "names an actor") {
			t.Errorf("an agent's own token with %s: %v, want a refusal", name, err)
		}
	}
}

// TestDelegationInTheIssuersFile: the key parses, and a value that is not
// `user` is refused at load rather than read as "the tokens are the agents'
// own", which would look for an agent bound to a human's subject.
func TestDelegationInTheIssuersFile(t *testing.T) {
	const head = "issuers:\n  - issuer: https://idp.example\n    jwks_url: https://idp.example/jwks\n    audience: pamvmcp\n"
	iss, err := jwtid.ParseIssuers(strings.NewReader(head + "    delegation: user\n"))
	if err != nil || len(iss) != 1 || !iss[0].UserDelegation() {
		t.Fatalf("delegation: user: %+v %v", iss, err)
	}
	if _, err := jwtid.New(iss); err != nil {
		t.Fatal(err)
	}
	iss, err = jwtid.ParseIssuers(strings.NewReader(head))
	if err != nil || iss[0].UserDelegation() {
		t.Fatalf("left out: %+v %v", iss, err)
	}
	for _, bad := range []string{"users", "User", "agent", "true", "none"} {
		iss, err := jwtid.ParseIssuers(strings.NewReader(head + "    delegation: " + bad + "\n"))
		if err == nil {
			_, err = jwtid.New(iss)
		}
		if err == nil || !strings.Contains(err.Error(), "delegation must be user or left out") {
			t.Errorf("delegation: %s: %v", bad, err)
		}
	}
}
