package jwtid_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
)

func newVerifier(t *testing.T, is *jwtidtest.Issuer) *jwtid.Verifier {
	t.Helper()
	v, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: is.Audience}})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Every algorithm verifies against the live JWKS, and every way a token can
// be wrong is refused: audience, expiry, validity window, signature, key id,
// algorithm, issuer. All refusals wrap ErrInvalid.
func TestVerifyAlgorithmsAndRefusals(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	v := newVerifier(t, is)
	ctx := context.Background()
	for _, alg := range []string{"RS256", "ES256", "EdDSA"} {
		c, err := v.Verify(ctx, is.Token(t, alg, jwtidtest.Claims{Sub: "spiffe://x/bot"}))
		if err != nil || c.Subject != "spiffe://x/bot" || c.Issuer != is.URL || c.Audience != "pamvmcp" || c.Expiry.IsZero() {
			t.Fatalf("%s: %+v %v", alg, c, err)
		}
	}
	// aud as an array containing ours is fine; one without ours is not.
	if _, err := v.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a", Aud: []string{"other", "pamvmcp"}})); err != nil {
		t.Fatal(err)
	}
	refusals := map[string]string{
		"wrong audience":   is.Token(t, "RS256", jwtidtest.Claims{Sub: "a", Aud: "someone-else"}),
		"audience array":   is.Token(t, "RS256", jwtidtest.Claims{Sub: "a", Aud: []string{"x", "y"}}),
		"expired":          is.Token(t, "ES256", jwtidtest.Claims{Sub: "a", Exp: time.Now().Add(-2 * time.Minute)}),
		"not yet valid":    is.Token(t, "EdDSA", jwtidtest.Claims{Sub: "a", Nbf: time.Now().Add(5 * time.Minute)}),
		"issued in future": is.Token(t, "RS256", jwtidtest.Claims{Sub: "a", Iat: time.Now().Add(5 * time.Minute)}),
		"no expiry":        is.TokenNoExp(t, "a"),
		"no subject":       is.Token(t, "RS256", jwtidtest.Claims{Sub: ""}),
		"alg none":         is.TokenUnsigned(t, "a"),
		"unknown issuer":   is.Token(t, "RS256", jwtidtest.Claims{Sub: "a", Iss: "https://stranger.example"}),
		"unknown kid":      is.TokenWithKid(t, "a", "nope"),
		"not a jws":        "just-a-key",
		"two dots no body": "a..b",
		"tampered payload": tamper(is.Token(t, "RS256", jwtidtest.Claims{Sub: "a"})),
		"tampered sig":     tamperSig(is.Token(t, "EdDSA", jwtidtest.Claims{Sub: "a"})),
	}
	for name, tok := range refusals {
		if _, err := v.Verify(ctx, tok); !errors.Is(err, jwtid.ErrInvalid) {
			t.Fatalf("%s: want ErrInvalid, got %v", name, err)
		}
	}
	// A token that expired thirty seconds ago is inside the 60 s skew.
	if _, err := v.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a", Exp: time.Now().Add(-30 * time.Second)})); err != nil {
		t.Fatalf("skew: %v", err)
	}
}

// A rotated issuer key is picked up on the first token that names the new
// kid; a flood of unknown kids does not become a flood of fetches.
func TestRefreshOnUnknownKidIsRateLimited(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	v := newVerifier(t, is)
	ctx := context.Background()
	if _, err := v.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a"})); err != nil {
		t.Fatal(err)
	}
	before := is.Fetches()
	for i := 0; i < 20; i++ {
		if _, err := v.Verify(ctx, is.TokenWithKid(t, "a", "bogus")); !errors.Is(err, jwtid.ErrInvalid) {
			t.Fatal(err)
		}
	}
	if is.Fetches() != before {
		t.Fatalf("unknown kids within a minute of the last fetch must not refetch: %d -> %d", before, is.Fetches())
	}
	old := is.Token(t, "ES256", jwtidtest.Claims{Sub: "a"})
	is.Rotate(t)
	// The minute has not passed, so the rotated key is not seen yet …
	if _, err := v.Verify(ctx, is.Token(t, "ES256", jwtidtest.Claims{Sub: "a"})); err == nil {
		t.Fatal("rotated key accepted before the refresh window")
	}
	// … until the window passes (the clock is advanced through the exported hook).
	jwtid.AdvanceClockForTest(v, 2*time.Minute)
	if _, err := v.Verify(ctx, is.Token(t, "ES256", jwtidtest.Claims{Sub: "a"})); err != nil {
		t.Fatalf("rotated key not picked up: %v", err)
	}
	if _, err := v.Verify(ctx, old); !errors.Is(err, jwtid.ErrInvalid) {
		t.Fatal("a token signed by the retired key still verifies")
	}
	// An unreachable JWKS on first use is a refusal, not a panic or a hang.
	is2 := jwtidtest.New(t, "pamvmcp")
	is2.SetDown(true)
	v2 := newVerifier(t, is2)
	if _, err := v2.Verify(ctx, is2.Token(t, "RS256", jwtidtest.Claims{Sub: "a"})); !errors.Is(err, jwtid.ErrInvalid) {
		t.Fatal(err)
	}
}

// Gap G74: a key the issuer withdrew from its key set stops verifying within
// the keys' age, even when every other token names a key PAMvMCP holds, so no
// unknown kid ever forces a fetch; and an issuer that cannot be reached keeps
// the keys it last published, so an outage of its key set is not an outage of
// every agent.
func TestWithdrawnKeyStopsVerifying(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	v := newVerifier(t, is)
	ctx := context.Background()
	later := time.Now().Add(time.Hour)
	stolen := is.Token(t, "ES256", jwtidtest.Claims{Sub: "a", Exp: later})
	if _, err := v.Verify(ctx, stolen); err != nil {
		t.Fatal(err)
	}
	is.Withdraw("ec-1")
	// Every honest token names a key PAMvMCP holds: nothing ever looks again.
	honest := func() string { return is.Token(t, "RS256", jwtidtest.Claims{Sub: "a", Exp: later}) }
	jwtid.AdvanceClockForTest(v, 6*time.Minute)
	if _, err := v.Verify(ctx, honest()); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(ctx, stolen); !errors.Is(err, jwtid.ErrInvalid) {
		t.Fatalf("a key its issuer withdrew still verifies: %v", err)
	}
	// The issuer's key set goes down: what it published last stays in force,
	// and the attempts are spaced, not one per token.
	is.SetDown(true)
	jwtid.AdvanceClockForTest(v, 12*time.Minute)
	before := is.Fetches()
	for i := 0; i < 10; i++ {
		if _, err := v.Verify(ctx, honest()); err != nil {
			t.Fatalf("an unreachable key set refused a key it had published: %v", err)
		}
	}
	if n := is.Fetches() - before; n > 1 {
		t.Fatalf("%d fetches for ten tokens while the key set is down", n)
	}
	// Back up, the issuer withdraws every key: an empty key set is what it
	// says, and every token is refused, not served by the keys held before.
	is.SetDown(false)
	for _, kid := range []string{"rsa-1", "ec-1", "ed-1", "enc-1"} {
		is.Withdraw(kid)
	}
	jwtid.AdvanceClockForTest(v, 2*time.Minute)
	if _, err := v.Verify(ctx, honest()); err == nil || !strings.Contains(err.Error(), "publishes no key") {
		t.Fatalf("an issuer that withdrew every key: %v", err)
	}
}

// While one token refreshes stale keys from a slow issuer, the others are
// verified with the keys PAMvMCP holds: nobody waits on that fetch (gap G74
// must not undo G42).
func TestStaleKeysRefreshWithoutHoldingOthers(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	v := newVerifier(t, is)
	ctx := context.Background()
	tok := is.Token(t, "RS256", jwtidtest.Claims{Sub: "a", Exp: time.Now().Add(time.Hour)})
	if _, err := v.Verify(ctx, tok); err != nil {
		t.Fatal(err)
	}
	jwtid.AdvanceClockForTest(v, 6*time.Minute)
	is.SetDelay(3 * time.Second)
	done := make(chan error, 1)
	go func() {
		_, err := v.Verify(ctx, tok)
		done <- err
	}()
	for deadline := time.Now().Add(2 * time.Second); is.Fetches() < 2 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if is.Fetches() < 2 {
		t.Fatal("the stale keys were not refreshed")
	}
	start := time.Now()
	if _, err := v.Verify(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("a token waited %v for another token's refresh", d)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A JWKS file works like a URL without the refresh; the loader is strict.
func TestIssuersFileAndJWKSFile(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	dir := t.TempDir()
	jwks := filepath.Join(dir, "jwks.json")
	if err := os.WriteFile(jwks, is.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "issuers.yaml")
	body := "issuers:\n  - issuer: " + is.URL + "\n    jwks_file: " + jwks + "\n    audience: pamvmcp\n"
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	issuers, err := jwtid.LoadIssuers(file)
	if err != nil || len(issuers) != 1 || issuers[0].Issuer != is.URL {
		t.Fatalf("%+v %v", issuers, err)
	}
	v, err := jwtid.New(issuers)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Known(is.URL) || v.Known("https://other") || v.Len() != 1 {
		t.Fatal("Known/Len")
	}
	if _, err := v.Verify(context.Background(), is.Token(t, "EdDSA", jwtidtest.Claims{Sub: "a"})); err != nil {
		t.Fatal(err)
	}
	for name, yaml := range map[string]string{
		"unknown key":     "issuers:\n  - issuer: https://a\n    jwks_url: https://a/jwks\n    audience: x\n    extra: 1\n",
		"empty list":      "issuers: []\n",
		"empty file":      "",
		"no audience":     "issuers:\n  - issuer: https://a\n    jwks_url: https://a/jwks\n",
		"both sources":    "issuers:\n  - issuer: https://a\n    jwks_url: https://a/jwks\n    jwks_file: /x\n    audience: x\n",
		"neither source":  "issuers:\n  - issuer: https://a\n    audience: x\n",
		"plain http":      "issuers:\n  - issuer: https://a\n    jwks_url: http://a.example/jwks\n    audience: x\n",
		"duplicate":       "issuers:\n  - issuer: https://a\n    jwks_url: https://a/jwks\n    audience: x\n  - issuer: https://a\n    jwks_url: https://a/jwks\n    audience: x\n",
		"missing jwks":    "issuers:\n  - issuer: https://a\n    jwks_file: " + filepath.Join(dir, "nope.json") + "\n    audience: x\n",
		"empty jwks file": "issuers:\n  - issuer: https://a\n    jwks_file: " + writeFile(t, dir, "empty.json", `{"keys":[]}`) + "\n    audience: x\n",
	} {
		iss, err := jwtid.ParseIssuers(strings.NewReader(yaml))
		if err == nil {
			_, err = jwtid.New(iss)
		}
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// A nil verifier (no issuers configured) refuses everything, opaquely.
	var none *jwtid.Verifier
	if _, err := none.Verify(context.Background(), is.Token(t, "RS256", jwtidtest.Claims{Sub: "a"})); !errors.Is(err, jwtid.ErrInvalid) || none.Known(is.URL) {
		t.Fatal("nil verifier must refuse")
	}
}

// Watch swaps in a good file and keeps the old verifier on a bad one.
func TestWatch(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	dir := t.TempDir()
	file := filepath.Join(dir, "issuers.yaml")
	good := "issuers:\n  - issuer: " + is.URL + "\n    jwks_url: " + is.JWKSURL() + "\n    audience: pamvmcp\n"
	if err := os.WriteFile(file, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changed := make(chan *jwtid.Verifier, 4)
	failed := make(chan error, 4)
	go jwtid.Watch(ctx, file, 20*time.Millisecond, func(v *jwtid.Verifier) { changed <- v }, func(err error) { failed <- err })
	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(file, []byte("issuers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-failed:
		if err == nil {
			t.Fatal("nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("bad file not reported")
	}
	if err := os.WriteFile(file, []byte(good+"  - issuer: https://second.example\n    jwks_url: https://second.example/jwks\n    audience: pamvmcp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-changed:
		if v.Len() != 2 {
			t.Fatalf("reloaded verifier has %d issuers", v.Len())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("good file not reloaded")
	}
}

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// tamper flips a character inside the payload segment.
func tamper(tok string) string {
	parts := strings.Split(tok, ".")
	p := []byte(parts[1])
	if p[3] == 'A' {
		p[3] = 'B'
	} else {
		p[3] = 'A'
	}
	return parts[0] + "." + string(p) + "." + parts[2]
}

// tamperSig flips a character inside the signature segment.
func tamperSig(tok string) string {
	parts := strings.Split(tok, ".")
	s := []byte(parts[2])
	if s[0] == 'A' {
		s[0] = 'B'
	} else {
		s[0] = 'A'
	}
	return parts[0] + "." + parts[1] + "." + string(s)
}

// Gap G42: a slow JWKS stalls only its own issuer, and an issuer whose keys
// never loaded is fetched once per window however many tokens name it.
func TestSlowIssuerDoesNotStallOthers(t *testing.T) {
	slow, fast := jwtidtest.New(t, "pamvmcp"), jwtidtest.New(t, "pamvmcp")
	slow.SetDelay(2 * time.Second)
	v, err := jwtid.New([]jwtid.Issuer{
		{Issuer: slow.URL, JWKSURL: slow.JWKSURL(), Audience: "pamvmcp"},
		{Issuer: fast.URL, JWKSURL: fast.JWKSURL(), Audience: "pamvmcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	done := make(chan error, 1)
	go func() {
		_, err := v.Verify(ctx, slow.Token(t, "RS256", jwtidtest.Claims{Sub: "a"}))
		done <- err
	}()
	time.Sleep(100 * time.Millisecond) // the slow fetch is in flight
	start := time.Now()
	if _, err := v.Verify(ctx, fast.Token(t, "ES256", jwtidtest.Claims{Sub: "b"})); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("another issuer's token waited %v behind a slow JWKS", d)
	}
	if err := <-done; err != nil {
		t.Fatalf("the slow issuer's own token: %v", err)
	}
}

func TestUnloadedIssuerFetchesOncePerWindow(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	is.SetDown(true)
	v := newVerifier(t, is)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// An allowed alg with any signature: the key is looked up before the
			// signature is checked, which is what makes this path unauthenticated.
			if _, err := v.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a"})); !errors.Is(err, jwtid.ErrInvalid) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := is.Fetches(); n != 1 {
		t.Fatalf("20 tokens against an unloaded issuer made %d fetches, want 1", n)
	}
	// Back up, but inside the window: still refused, still no fetch.
	is.SetDown(false)
	if _, err := v.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a"})); !errors.Is(err, jwtid.ErrInvalid) || is.Fetches() != 1 {
		t.Fatalf("fetched inside the window: %v %d", err, is.Fetches())
	}
	jwtid.AdvanceClockForTest(v, 11*time.Second)
	if _, err := v.Verify(ctx, is.Token(t, "RS256", jwtidtest.Claims{Sub: "a"})); err != nil || is.Fetches() != 2 {
		t.Fatalf("not retried after the window: %v %d", err, is.Fetches())
	}
}
