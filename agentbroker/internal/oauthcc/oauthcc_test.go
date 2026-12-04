package oauthcc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// endpoint is a token endpoint that accepts one client and counts requests.
type endpoint struct {
	t         *testing.T
	srv       *httptest.Server
	requests  atomic.Int64
	expiresIn string // raw JSON for expires_in; "" omits it
	tokenType string
	fail      func(w http.ResponseWriter) bool // optional override
}

func newEndpoint(t *testing.T) *endpoint {
	t.Helper()
	e := &endpoint{t: t, expiresIn: "3600", tokenType: "Bearer"}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.requests.Add(1)
		if e.fail != nil && e.fail(w) {
			return
		}
		id, secret, ok := r.BasicAuth()
		if r.Method != http.MethodPost || !ok || id != "gw" || secret != "s3cret-value" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"bad credentials s3cret-value"}`))
			return
		}
		if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported_grant_type"}`))
			return
		}
		body := `{"access_token":"tok-` + strings.ReplaceAll(r.PostForm.Get("scope"), " ", "_") + `-` + itoa(e.requests.Load()) + `","token_type":"` + e.tokenType + `"`
		if e.expiresIn != "" {
			body += `,"expires_in":` + e.expiresIn
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body + "}"))
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestMintCachesAndForgets(t *testing.T) {
	ctx := context.Background()
	e := newEndpoint(t)
	m := New(Config{AllowHTTP: true})
	now := time.Now()
	m.now = func() time.Time { return now }

	tok, err := m.Token(ctx, "cred-1", e.srv.URL, "gw", "s3cret-value", "mcp:tools")
	if err != nil || !strings.HasPrefix(tok, "tok-mcp:tools-") {
		t.Fatalf("%q %v", tok, err)
	}
	// Cached: a second call costs no request.
	again, _ := m.Token(ctx, "cred-1", e.srv.URL, "gw", "s3cret-value", "mcp:tools")
	if again != tok || e.requests.Load() != 1 {
		t.Fatalf("not cached: %q requests=%d", again, e.requests.Load())
	}
	// Another key mints its own.
	other, _ := m.Token(ctx, "cred-2", e.srv.URL, "gw", "s3cret-value", "")
	if other == tok || e.requests.Load() != 2 {
		t.Fatal("keys share a cache")
	}
	// Expiry minus the skew: at 3600-30s the token is still served, a second later it is not.
	now = now.Add(3600*time.Second - skew - time.Second)
	if x, _ := m.Token(ctx, "cred-1", e.srv.URL, "gw", "s3cret-value", "mcp:tools"); x != tok {
		t.Fatal("expired early")
	}
	now = now.Add(2 * time.Second)
	if x, _ := m.Token(ctx, "cred-1", e.srv.URL, "gw", "s3cret-value", "mcp:tools"); x == tok || e.requests.Load() != 3 {
		t.Fatal("served past expiry")
	}
	// Forget: the next call mints again.
	m.Forget("cred-1")
	if _, err := m.Token(ctx, "cred-1", e.srv.URL, "gw", "s3cret-value", "mcp:tools"); err != nil || e.requests.Load() != 4 {
		t.Fatalf("forget: %v requests=%d", err, e.requests.Load())
	}
	m.ForgetAll()
	_, _ = m.Token(ctx, "cred-2", e.srv.URL, "gw", "s3cret-value", "")
	if e.requests.Load() != 5 {
		t.Fatal("forget all")
	}
}

func TestShortAndMissingExpiry(t *testing.T) {
	ctx := context.Background()
	e := newEndpoint(t)
	m := New(Config{AllowHTTP: true})
	// A token shorter than the skew is never cached: every call mints.
	e.expiresIn = "10"
	a, _ := m.Token(ctx, "k", e.srv.URL, "gw", "s3cret-value", "")
	b, _ := m.Token(ctx, "k", e.srv.URL, "gw", "s3cret-value", "")
	if a == b || e.requests.Load() != 2 {
		t.Fatalf("short-lived token cached: %q %q", a, b)
	}
	// No expires_in: cached for the default five minutes.
	e.expiresIn = ""
	now := time.Now()
	m.now = func() time.Time { return now }
	c, _ := m.Token(ctx, "k2", e.srv.URL, "gw", "s3cret-value", "")
	now = now.Add(defaultTTL - skew - time.Second)
	if d, _ := m.Token(ctx, "k2", e.srv.URL, "gw", "s3cret-value", ""); d != c {
		t.Fatal("default ttl not honoured")
	}
	now = now.Add(2 * time.Second)
	if d, _ := m.Token(ctx, "k2", e.srv.URL, "gw", "s3cret-value", ""); d == c {
		t.Fatal("default ttl not enforced")
	}
	// A quoted number is accepted.
	e.expiresIn = `"120"`
	if _, err := m.Token(ctx, "k3", e.srv.URL, "gw", "s3cret-value", ""); err != nil {
		t.Fatal(err)
	}
}

func TestRefusals(t *testing.T) {
	ctx := context.Background()
	e := newEndpoint(t)
	m := New(Config{AllowHTTP: true})
	// Wrong secret: the endpoint's error body names the secret; the error does not.
	_, err := m.Token(ctx, "k", e.srv.URL, "gw", "wrong-secret-xx", "")
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "wrong-secret-xx") {
		t.Fatalf("secret in error: %v", err)
	}
	// The endpoint echoing the right secret in an error is scrubbed too.
	e.fail = func(w http.ResponseWriter) bool {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request","error_description":"you sent s3cret-value"}`))
		return true
	}
	_, err = m.Token(ctx, "k", e.srv.URL, "gw", "s3cret-value", "")
	if err == nil || strings.Contains(err.Error(), "s3cret-value") || !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("%v", err)
	}
	// A non-bearer token type is refused and not cached.
	e.fail = nil
	e.tokenType = "mac"
	if _, err := m.Token(ctx, "k", e.srv.URL, "gw", "s3cret-value", ""); err == nil || !strings.Contains(err.Error(), "non-bearer") {
		t.Fatalf("%v", err)
	}
	e.tokenType = "Bearer"
	// Redirects are not followed: the secret never travels to the redirect target.
	hits := atomic.Int64{}
	tgt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	t.Cleanup(tgt.Close)
	e.fail = func(w http.ResponseWriter) bool {
		w.Header().Set("Location", tgt.URL)
		w.WriteHeader(http.StatusFound)
		return true
	}
	if _, err := m.Token(ctx, "k", e.srv.URL, "gw", "s3cret-value", ""); err == nil || !strings.Contains(err.Error(), "HTTP 302") || hits.Load() != 0 {
		t.Fatalf("redirect followed: %v hits=%d", err, hits.Load())
	}
	// Plaintext refused unless allowed; a bad scheme refused; empty id refused.
	strict := New(Config{})
	if _, err := strict.Token(ctx, "k", e.srv.URL, "gw", "s3cret-value", ""); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("%v", err)
	}
	if _, err := m.Token(ctx, "k", "ftp://x/token", "gw", "s3cret-value", ""); err == nil {
		t.Fatal("scheme")
	}
	if _, err := m.Token(ctx, "k", e.srv.URL, "", "s3cret-value", ""); err == nil {
		t.Fatal("empty id")
	}
	// Invalid JSON and a missing token are refused.
	e.fail = func(w http.ResponseWriter) bool { _, _ = w.Write([]byte(`not json`)); return true }
	if _, err := m.Token(ctx, "k", e.srv.URL, "gw", "s3cret-value", ""); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Fatalf("%v", err)
	}
	e.fail = func(w http.ResponseWriter) bool { _, _ = w.Write([]byte(`{"token_type":"bearer"}`)); return true }
	if _, err := m.Token(ctx, "k", e.srv.URL, "gw", "s3cret-value", ""); err == nil || !strings.Contains(err.Error(), "no access_token") {
		t.Fatalf("%v", err)
	}
}

func TestValidateTokenURL(t *testing.T) {
	if err := ValidateTokenURL("https://idp.example/token", false); err != nil {
		t.Fatal(err)
	}
	if err := ValidateTokenURL("http://idp.example/token", false); err == nil {
		t.Fatal("plaintext accepted")
	}
	if err := ValidateTokenURL("http://idp.example/token", true); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "idp.example/token", "ftp://idp/t", "https://"} {
		if err := ValidateTokenURL(bad, true); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
