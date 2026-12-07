package jwtid_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/jwtid"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid/jwtidtest"
)

// Phase 62 — tokens read exactly.

// TestOnlyAccessTokensAreBearers: everything below is signed by a key the
// issuer publishes and carries claims the front door would accept; what it
// says it is decides. An access token is untyped, JWT, JOSE or at+jwt, in any
// case and with or without `application/`; every other type an issuer signs
// is refused, the ones that exist today by name and one nobody has registered
// yet.
func TestOnlyAccessTokensAreBearers(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	v, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	typed := func(typ any) string {
		return is.Token(t, "ES256", jwtidtest.Claims{Sub: "agent-1", Header: map[string]any{"typ": typ}})
	}
	for _, typ := range []any{nil, "JWT", "jwt", "JOSE", "at+jwt", "AT+JWT", "application/at+jwt", "Application/JWT"} {
		if c, err := v.Verify(ctx, typed(typ)); err != nil || c.Subject != "agent-1" {
			t.Errorf("typ %v: %v, want it accepted", typ, err)
		}
	}
	for _, typ := range []string{
		"secevent+jwt",              // a Security Event Token (RFC 8417)
		"wit+jwt",                   // a workload identity token (WIMSE)
		"wpt+jwt",                   // a workload proof token (WIMSE)
		"txntoken+jwt",              // a transaction token
		"oauth-id-jag+jwt",          // an identity assertion grant
		"client-authentication+jwt", // a client assertion (RFC 7523 bis)
		"logout+jwt",                // a back-channel logout token
		"dpop+jwt",                  // a DPoP proof
		"application/wit+jwt",
		"WIT+JWT",
		"something-new+jwt",
		"at+jwt; charset=utf-8",
		"JWT\n",
	} {
		_, err := v.Verify(ctx, typed(typ))
		if !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), "not an access token") {
			t.Errorf("typ %q: %v, want a refusal by type", typ, err)
		}
	}
	// A type that is not a string is not a header PAMvMCP reads.
	if _, err := v.Verify(ctx, typed(7)); !errors.Is(err, jwtid.ErrInvalid) {
		t.Errorf("a numeric typ: %v", err)
	}
}

// TestCritIsRefused: a token that says its reader must understand an
// extension is read by one that understands none (RFC 7515 §4.1.11), whatever
// the extension, and whether the token is a bearer, an ID token or a SET.
func TestCritIsRefused(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	v, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser, Signals: &jwtid.Signals{}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, crit := range map[string]any{
		"an extension":   []string{"exp"},
		"an unknown one": []string{"https://example.com/ext"},
		"an empty list":  []string{},
		"not a list":     "b64",
	} {
		hdr := map[string]any{"crit": crit}
		tok := is.Token(t, "ES256", jwtidtest.Claims{Sub: "alice", Extra: map[string]any{"client_id": "claude-code"}, Header: hdr})
		if _, err := v.Verify(ctx, tok); !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), "crit") {
			t.Errorf("a bearer with %s: %v", name, err)
		}
		id := is.Token(t, "ES256", jwtidtest.Claims{Sub: "alice", Aud: "console", Iat: time.Now(), Extra: map[string]any{"nonce": "n-1"}, Header: hdr})
		if _, err := v.VerifyIDToken(ctx, id, is.URL, "console", "n-1"); !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), "crit") {
			t.Errorf("an ID token with %s: %v", name, err)
		}
	}
	// The same two tokens without it are accepted: the refusals above are
	// crit's.
	if _, err := v.Verify(ctx, is.Token(t, "ES256", jwtidtest.Claims{Sub: "alice", Extra: map[string]any{"client_id": "claude-code"}})); err != nil {
		t.Fatal(err)
	}
	id := is.Token(t, "ES256", jwtidtest.Claims{Sub: "alice", Aud: "console", Iat: time.Now(), Extra: map[string]any{"nonce": "n-1"}})
	if sub, err := v.VerifyIDToken(ctx, id, is.URL, "console", "n-1"); err != nil || sub != "alice" {
		t.Fatalf("the ID token without crit: %q %v", sub, err)
	}
}

func act(sub, iss, profile string, inner map[string]any) map[string]any {
	m := map[string]any{"sub": sub}
	if iss != "" {
		m["iss"] = iss
	}
	if profile != "" {
		m["sub_profile"] = profile
	}
	if inner != nil {
		m["act"] = inner
	}
	return m
}

// TestActorsReadWhole: the agent is the outermost actor, named at its own
// issuer when the token says so and that issuer is another; the actors nested
// inside are returned as a record, most recent first; and `may_act` changes
// nothing. Tokens shaped as the agent tokens of two vendors are among them.
func TestActorsReadWhole(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	v, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const agents = "https://agents.example"
	for name, c := range map[string]struct {
		sub         string
		extra       map[string]any
		client      string
		actorIssuer string
		user        string
		actors      string
	}{
		"one actor, no issuer": {"alice", map[string]any{"act": act("sre-agent", "", "", nil)}, "sre-agent", "", "alice", ""},
		"one actor, at the token's own issuer": {"alice", map[string]any{"act": act("sre-agent", is.URL, "ai_agent", nil)},
			"sre-agent", "", "alice", ""},
		"one actor, at another issuer": {"alice", map[string]any{"act": act("sre-agent", agents, "ai_agent", nil)},
			"sre-agent", agents, "alice", ""},
		// An agent identity a workforce IdP mints for a registered AI agent
		// acting for a signed-in user (the shape of Okta's cross-app access
		// tokens): the agent at the IdP's agent directory, client_id the app.
		"an agent token, vendor shape one": {"00u1abcd", map[string]any{"client_id": "0oa-web-app", "scope": "mcp:tools",
			"act": act("wlp1agent", "https://agents.okta.example", "ai_agent", nil)}, "wlp1agent", "https://agents.okta.example", "00u1abcd", ""},
		// A token exchanged twice (the shape of PingOne's agent delegation):
		// the user's app handed to an orchestrator, which handed to the agent.
		"an agent token, vendor shape two": {"7f0c-user", map[string]any{"client_id": "portal",
			"act": act("agent-42", "https://auth.pingone.example/agents", "ai_agent",
				act("orchestrator", "https://auth.pingone.example/agents", "ai_agent",
					act("portal", "", "client", nil)))},
			"agent-42", "https://auth.pingone.example/agents", "7f0c-user",
			`[{"sub":"orchestrator","iss":"https://auth.pingone.example/agents","sub_profile":"ai_agent"},{"sub":"portal","sub_profile":"client"}]`},
		"the subject's name at another issuer is another party": {"sre-agent", map[string]any{"act": act("sre-agent", agents, "", nil)},
			"sre-agent", agents, "sre-agent", ""},
		"the subject is the actor, in one namespace": {"sre-agent", map[string]any{"act": act("sre-agent", is.URL, "", nil)},
			"sre-agent", "", "", ""},
		"may_act is not read": {"alice", map[string]any{"client_id": "claude-code", "may_act": map[string]any{"sub": "mallory", "iss": agents}},
			"claude-code", "", "alice", ""},
		"may_act beside act is not read either": {"alice", map[string]any{"act": act("sre-agent", "", "", nil), "may_act": "anything"},
			"sre-agent", "", "alice", ""},
	} {
		got, err := v.Verify(ctx, is.Token(t, "ES256", jwtidtest.Claims{Sub: c.sub, Extra: c.extra}))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.Client != c.client || got.ActorIssuer != c.actorIssuer || got.User != c.user || got.Actors != c.actors || got.Issuer != is.URL {
			t.Errorf("%s: client %q at %q, user %q, actors %s\nwant client %q at %q, user %q, actors %s", name,
				got.Client, got.ActorIssuer, got.User, got.Actors, c.client, c.actorIssuer, c.user, c.actors)
		}
	}

	// The deepest chain accepted, and one actor more.
	nest := func(n int) map[string]any {
		var inner map[string]any
		for i := n; i >= 1; i-- {
			inner = act("a"+string(rune('0'+i)), "", "", inner)
		}
		return inner
	}
	got, err := v.Verify(ctx, is.Token(t, "ES256", jwtidtest.Claims{Sub: "alice", Extra: map[string]any{"act": nest(jwtid.MaxActors)}}))
	if err != nil || got.Client != "a1" {
		t.Fatalf("%d actors: %+v %v", jwtid.MaxActors, got, err)
	}
	var prior []jwtid.Actor
	if err := json.Unmarshal([]byte(got.Actors), &prior); err != nil || len(prior) != jwtid.MaxActors-1 || prior[0].Sub != "a2" || prior[len(prior)-1].Sub != "a8" {
		t.Fatalf("the earlier actors, most recent first: %s %v", got.Actors, err)
	}

	long := strings.Repeat("s", 250)
	for name, c := range map[string]struct {
		act any
		why string
	}{
		"one actor too many":             {nest(jwtid.MaxActors + 1), "more than"},
		"a nested act of no shape":       {map[string]any{"sub": "sre-agent", "act": "portal"}, "act names no actor"},
		"a nested act with no subject":   {map[string]any{"sub": "sre-agent", "act": map[string]any{"iss": agents}}, "act names no actor"},
		"an issuer that is not a string": {map[string]any{"sub": "sre-agent", "iss": 7}, "act names no actor"},
		"a profile that is not a string": {map[string]any{"sub": "sre-agent", "sub_profile": []string{"ai_agent"}}, "act names no actor"},
		"a control character in a name":  {act("sre-agent", "", "", act("portal\nactors:\"x\"", "", "", nil)), "cannot carry"},
		"a control character in an iss":  {act("sre-agent", "https://a.example\x00", "", nil), "cannot carry"},
		"a subject past the bound":       {act(strings.Repeat("s", jwtid.MaxUserLen+1), "", "", nil), "cannot carry"},
		"a profile past the bound":       {act("sre-agent", "", strings.Repeat("p", 65), nil), "cannot carry"},
		"a chain the record cannot hold": {act("sre-agent", "", "", act(long, long, "", act(long, long, "", act(long, long, "", nil)))), "do not fit the record"},
	} {
		_, err := v.Verify(ctx, is.Token(t, "ES256", jwtidtest.Claims{Sub: "alice", Extra: map[string]any{"act": c.act}}))
		if !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want a refusal saying %q", name, err, c.why)
		}
	}
}

// TestSPIFFEBundle: an issuer declared `spiffe:` reads its keys from the
// trust domain's bundle, takes only the JWT-SVID authorities with a key id,
// and holds its tokens to what a JWT-SVID is. A JWT-SVID without `iss` is
// matched by its subject's trust domain, at the front door and only there.
func TestSPIFFEBundle(t *testing.T) {
	td := jwtidtest.New(t, "pamvmcp")
	plain := jwtidtest.New(t, "pamvmcp")
	const domain = "prod.example.org"
	const workload = "spiffe://prod.example.org/ns/agents/sa/deployer"
	v, err := jwtid.New([]jwtid.Issuer{
		{Issuer: td.URL, JWKSURL: td.BundleURL(), Audience: "pamvmcp", Scopes: jwtid.ScopesIgnore, SPIFFE: &jwtid.SPIFFE{TrustDomain: domain}},
		// The same kind of document behind an issuer not declared spiffe:
		// its jwt-svid keys verify nothing.
		{Issuer: plain.URL, JWKSURL: plain.BundleURL(), Audience: "pamvmcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if got, ok := v.SPIFFE(td.URL); !ok || got != domain {
		t.Fatalf("SPIFFE(%s) = %q %v", td.URL, got, ok)
	}
	if _, ok := v.SPIFFE(plain.URL); ok {
		t.Fatal("an issuer not declared spiffe reported as one")
	}

	for name, c := range map[string]jwtidtest.Claims{
		"with iss":           {Sub: workload},
		"without iss":        {Sub: workload, NoIss: true},
		"typed JOSE":         {Sub: workload, NoIss: true, Header: map[string]any{"typ": "JOSE"}},
		"untyped":            {Sub: workload, NoIss: true, Header: map[string]any{"typ": nil}},
		"a one-segment path": {Sub: "spiffe://prod.example.org/deployer", NoIss: true},
	} {
		for _, alg := range []string{"RS256", "ES256"} {
			got, err := v.Verify(ctx, td.Token(t, alg, c))
			if err != nil || got.Issuer != td.URL || got.Subject != c.Sub || got.UserDelegation || got.ScopesEnforced {
				t.Errorf("a JWT-SVID %s (%s): %+v %v", name, alg, got, err)
			}
		}
	}

	for name, c := range map[string]struct {
		alg    string
		claims jwtidtest.Claims
		why    string
	}{
		"EdDSA, which no JWT-SVID is signed with": {"EdDSA", jwtidtest.Claims{Sub: workload}, "not one a JWT-SVID is signed with"},
		"no key id":                          {"ES256", jwtidtest.Claims{Sub: workload, Header: map[string]any{"kid": nil}}, "names its key"},
		"another trust domain, with iss":     {"ES256", jwtidtest.Claims{Sub: "spiffe://other.example.org/ns/agents/sa/deployer"}, "not a SPIFFE ID of the trust domain"},
		"another trust domain, without iss":  {"ES256", jwtidtest.Claims{Sub: "spiffe://other.example.org/ns/agents/sa/deployer", NoIss: true}, "not trusted"},
		"a longer trust domain":              {"ES256", jwtidtest.Claims{Sub: "spiffe://prod.example.org.evil.example/x"}, "not a SPIFFE ID of the trust domain"},
		"the trust domain alone":             {"ES256", jwtidtest.Claims{Sub: "spiffe://prod.example.org"}, "not a SPIFFE ID of the trust domain"},
		"an empty path":                      {"ES256", jwtidtest.Claims{Sub: "spiffe://prod.example.org/"}, "not a SPIFFE ID of the trust domain"},
		"a path that climbs":                 {"ES256", jwtidtest.Claims{Sub: "spiffe://prod.example.org/ns/../admin"}, "not a SPIFFE ID of the trust domain"},
		"a path with a query":                {"ES256", jwtidtest.Claims{Sub: workload + "?x=1"}, "not a SPIFFE ID of the trust domain"},
		"a subject that is no SPIFFE ID":     {"ES256", jwtidtest.Claims{Sub: "system:serviceaccount:agents:deployer"}, "not a SPIFFE ID of the trust domain"},
		"a type that is not an access token": {"ES256", jwtidtest.Claims{Sub: workload, Header: map[string]any{"typ": "wit+jwt"}}, "not an access token"},
		"an actor":                           {"ES256", jwtidtest.Claims{Sub: workload, Extra: map[string]any{"act": map[string]any{"sub": "x"}}}, "names an actor"},
	} {
		_, err := v.Verify(ctx, td.Token(t, c.alg, c.claims))
		if !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want a refusal saying %q", name, err, c.why)
		}
	}

	// The bundle holds the RSA key three more times: as an X.509 authority,
	// as a plain signing key, and as a JWT-SVID authority with no key id.
	// A token naming either of the first two is signed by a key the bundle
	// publishes, and is not a JWT-SVID's.
	for _, kid := range []string{jwtidtest.X509Kid, jwtidtest.SigKid} {
		tok := td.Token(t, "RS256", jwtidtest.Claims{Sub: workload, Header: map[string]any{"kid": kid}})
		if _, err := v.Verify(ctx, tok); !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), "unknown key id") {
			t.Errorf("a token under the bundle's %s key: %v", kid, err)
		}
	}
	// And behind an issuer not declared spiffe, the bundle's JWT-SVID keys
	// verify nothing, while its plain signing key does what it always did.
	if _, err := v.Verify(ctx, plain.Token(t, "ES256", jwtidtest.Claims{Sub: "agent-1"})); !errors.Is(err, jwtid.ErrInvalid) {
		t.Errorf("a jwt-svid key verified for an issuer not declared spiffe: %v", err)
	}
	if _, err := v.Verify(ctx, plain.Token(t, "RS256", jwtidtest.Claims{Sub: "agent-1", Header: map[string]any{"kid": jwtidtest.SigKid}})); err != nil {
		t.Errorf("the plain signing key of the same document: %v", err)
	}
	// A token with no iss finds no issuer through a subject that is no
	// SPIFFE ID, and none anywhere but the front door.
	if _, err := v.Verify(ctx, plain.Token(t, "RS256", jwtidtest.Claims{Sub: "agent-1", NoIss: true, Header: map[string]any{"kid": jwtidtest.SigKid}})); !errors.Is(err, jwtid.ErrInvalid) {
		t.Errorf("a token with no iss from a plain issuer: %v", err)
	}
	if _, err := v.VerifyIDToken(ctx, td.Token(t, "ES256", jwtidtest.Claims{Sub: workload, NoIss: true, Aud: "console", Iat: time.Now(), Extra: map[string]any{"nonce": "n"}}), td.URL, "console", "n"); !errors.Is(err, jwtid.ErrInvalid) || !strings.Contains(err.Error(), "not trusted") {
		t.Errorf("a JWT-SVID with no iss as an ID token: %v", err)
	}
}

// TestSPIFFEBundleRefresh: a bundle says how often to read it again, and is
// believed between one and five minutes; a key it stops publishing stops
// verifying on that schedule.
func TestSPIFFEBundleRefresh(t *testing.T) {
	const workload = "spiffe://prod.example.org/agent"
	for name, c := range map[string]struct {
		hint       int64         // -1: the bundle names none
		still, not time.Duration // an age the keys still serve at, and one they are re-read at
	}{
		"no hint: as any issuer's keys": {-1, 4 * time.Minute, 5*time.Minute + time.Second},
		"two minutes":                   {120, 119 * time.Second, 121 * time.Second},
		"a second: held to a minute":    {1, 59 * time.Second, 61 * time.Second},
		"zero: held to a minute":        {0, 59 * time.Second, 61 * time.Second},
		"an hour: held to five minutes": {3600, 4 * time.Minute, 5*time.Minute + time.Second},
	} {
		td := jwtidtest.New(t, "pamvmcp")
		if c.hint >= 0 {
			td.SetRefreshHint(c.hint)
		}
		v, err := jwtid.New([]jwtid.Issuer{{Issuer: td.URL, JWKSURL: td.BundleURL(), Audience: "pamvmcp", SPIFFE: &jwtid.SPIFFE{TrustDomain: "prod.example.org"}}})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		tok := td.Token(t, "ES256", jwtidtest.Claims{Sub: workload, NoIss: true, Exp: time.Now().Add(time.Hour)})
		if _, err := v.Verify(ctx, tok); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		td.Withdraw("ec-1")
		jwtid.AdvanceClockForTest(v, c.still)
		if _, err := v.Verify(ctx, tok); err != nil {
			t.Errorf("%s: the keys were read again after %s: %v", name, c.still, err)
		}
		jwtid.AdvanceClockForTest(v, c.not-c.still)
		if _, err := v.Verify(ctx, tok); !errors.Is(err, jwtid.ErrInvalid) {
			t.Errorf("%s: a withdrawn key still verifies after %s: %v", name, c.not, err)
		}
	}
}

// TestSPIFFEInTheIssuersFile: the key parses; a trust domain that is not a
// name, one declared twice, and one on an issuer of people are refused at
// load; and a bundle on disk must hold a JWT-SVID authority.
func TestSPIFFEInTheIssuersFile(t *testing.T) {
	const head = "issuers:\n  - issuer: https://spire.example\n    jwks_url: https://spire.example/bundle\n    audience: pamvmcp\n"
	iss, err := jwtid.ParseIssuers(strings.NewReader(head + "    spiffe: {trust_domain: prod.example.org}\n"))
	if err != nil || len(iss) != 1 || iss[0].SPIFFE == nil || iss[0].SPIFFE.TrustDomain != "prod.example.org" {
		t.Fatalf("spiffe: %+v %v", iss, err)
	}
	if _, err := jwtid.New(iss); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ tail, why string }{
		"no trust domain":      {"    spiffe: {}\n", "needs trust_domain"},
		"a SPIFFE ID":          {"    spiffe: {trust_domain: \"spiffe://prod.example.org\"}\n", "needs trust_domain"},
		"upper case":           {"    spiffe: {trust_domain: Prod.example.org}\n", "needs trust_domain"},
		"a path":               {"    spiffe: {trust_domain: prod.example.org/ns}\n", "needs trust_domain"},
		"an issuer of people":  {"    spiffe: {trust_domain: prod.example.org}\n    delegation: user\n", "not for an issuer declared delegation"},
		"an unknown key":       {"    spiffe: {trust_domain: prod.example.org, bundle: x}\n", "not found"},
		"a domain named twice": {"    spiffe: {trust_domain: prod.example.org}\n  - issuer: https://spire-2.example\n    jwks_url: https://spire-2.example/bundle\n    audience: pamvmcp\n    spiffe: {trust_domain: prod.example.org}\n", "two issuers"},
	} {
		iss, err := jwtid.ParseIssuers(strings.NewReader(head + c.tail))
		if err == nil {
			_, err = jwtid.New(iss)
		}
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want a refusal saying %q", name, err, c.why)
		}
	}
	// New refuses the twice-named domain by itself too: the api builds
	// verifiers from issuers that never passed through a file.
	two := []jwtid.Issuer{
		{Issuer: "https://a.example", JWKSURL: "https://a.example/b", Audience: "pamvmcp", SPIFFE: &jwtid.SPIFFE{TrustDomain: "prod.example.org"}},
		{Issuer: "https://b.example", JWKSURL: "https://b.example/b", Audience: "pamvmcp", SPIFFE: &jwtid.SPIFFE{TrustDomain: "prod.example.org"}},
	}
	if _, err := jwtid.New(two); err == nil || !strings.Contains(err.Error(), "both declare") {
		t.Errorf("New with one trust domain twice: %v", err)
	}

	// A bundle on disk: its JWT-SVID authorities serve, and one with none is
	// refused at load like a key file with no key.
	td := jwtidtest.New(t, "pamvmcp")
	dir := t.TempDir()
	good := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(good, td.Bundle(), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := jwtid.New([]jwtid.Issuer{{Issuer: "spiffe://prod.example.org", JWKSFile: good, Audience: "pamvmcp", SPIFFE: &jwtid.SPIFFE{TrustDomain: "prod.example.org"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.Verify(context.Background(), td.Token(t, "RS256", jwtidtest.Claims{Sub: "spiffe://prod.example.org/agent", NoIss: true})); err != nil || got.Issuer != "spiffe://prod.example.org" {
		t.Fatalf("a JWT-SVID under a bundle on disk: %+v %v", got, err)
	}
	none := filepath.Join(dir, "jwks.json")
	if err := os.WriteFile(none, td.JWKS(), 0o600); err != nil { // signing keys, no JWT-SVID authority
		t.Fatal(err)
	}
	if _, err := jwtid.New([]jwtid.Issuer{{Issuer: "spiffe://prod.example.org", JWKSFile: none, Audience: "pamvmcp", SPIFFE: &jwtid.SPIFFE{TrustDomain: "prod.example.org"}}}); err == nil || !strings.Contains(err.Error(), "no usable signing key") {
		t.Errorf("a bundle with no JWT-SVID authority: %v", err)
	}
}

// TestExampleIssuersFileLoads: the file shipped under deploy/ is what an
// operator copies; it parses, builds a verifier, and declares the trust
// domain its comments describe.
func TestExampleIssuersFileLoads(t *testing.T) {
	iss, err := jwtid.LoadIssuers(filepath.Join("..", "..", "..", "deploy", "agent-broker", "issuers.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	domains := 0
	for _, is := range iss {
		if is.SPIFFE != nil {
			domains++
		}
	}
	if len(iss) < 2 || domains != 1 {
		t.Fatalf("%d issuers, %d of them trust domains", len(iss), domains)
	}
}
