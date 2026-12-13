package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/auth"
)

// TestATimeBoxedTokenBoxesWhatItMakes is finding EE (PAMv2's Phase 14): a
// person given a token that expires makes a personal token and a key for the
// SSH proxy with it, and both end when it does: the token is capped, the key
// carries the expiry. Before, a day's token made a 90-day token and a key
// with no expiry. A person whose token does not expire makes them as before,
// and a person signed in through a directory is not held to the expiry of the
// row's token they never used.
func TestATimeBoxedTokenBoxesWhatItMakes(t *testing.T) {
	srv, _ := newTestServerAuthn(t, fakeAuthenticator{username: "dana", password: "pw", role: auth.RoleUser})
	person := func(name string, ttl int) string {
		t.Helper()
		in := map[string]any{"username": name, "role": "user"}
		if ttl > 0 {
			in["token_ttl_hours"] = ttl
		}
		code, body := do(t, srv, http.MethodPost, "/api/users", testAPIKey, in)
		if code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", name, code, body)
		}
		return jsonMap(t, body)["token"].(string)
	}
	key := func() string {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sp, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp)))
	}
	expiry := func(m map[string]any) *time.Time {
		t.Helper()
		s, ok := m["expires_at"].(string)
		if !ok {
			return nil
		}
		at, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t.Fatal(err)
		}
		return &at
	}
	makeBoth := func(token string) (tok, sshKey *time.Time) {
		t.Helper()
		code, body := do(t, srv, http.MethodPost, "/api/me/tokens", token, map[string]any{"name": "ci", "expires_in_days": 90})
		if code != http.StatusCreated {
			t.Fatalf("a personal token: %d %s", code, body)
		}
		tok = expiry(jsonMap(t, body)["personal_token"].(map[string]any))
		code, body = do(t, srv, http.MethodPost, "/api/me/ssh-keys", token, map[string]any{"name": "laptop", "public_key": key()})
		if code != http.StatusCreated {
			t.Fatalf("an SSH key: %d %s", code, body)
		}
		return tok, expiry(jsonMap(t, body))
	}
	now := time.Now()

	// A day's token: both end within the day.
	tok, k := makeBoth(person("pat", 24))
	if tok == nil || tok.After(now.Add(24*time.Hour+time.Minute)) {
		t.Fatalf("the personal token outlives the day's token: %v", tok)
	}
	if k == nil || k.After(now.Add(24*time.Hour+time.Minute)) || k.Before(now.Add(23*time.Hour)) {
		t.Fatalf("the SSH key does not end with the day's token: %v", k)
	}

	// A token without an expiry: as before.
	tok, k = makeBoth(person("rob", 0))
	if tok == nil || tok.Before(now.Add(89*24*time.Hour)) || k != nil {
		t.Fatalf("without an expiry: token %v, key %v", tok, k)
	}

	// Dana has a row whose token lasts an hour, and signs in by password
	// through the directory: that token is not hers to be held to.
	person("dana", 1)
	code, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "dana", "password": "pw"})
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("dana's sign-in: %d %s", code, body)
	}
	tok, k = makeBoth(jsonMap(t, body)["token"].(string))
	if tok == nil || tok.Before(now.Add(89*24*time.Hour)) || k != nil {
		t.Fatalf("signed in through the directory: token %v, key %v", tok, k)
	}
}
