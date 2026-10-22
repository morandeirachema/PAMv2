package httpexec

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseAllow(t *testing.T) {
	if _, err := ParseAllow(nil); err == nil {
		t.Fatal("an empty allow list was accepted")
	}
	good := []string{"GET /", "GET /v1/items/*", "POST /v1/items", "GET /v1/reports/**", "DELETE /v1/items/*/tags/*", "PUT /a:b/c~d/e.json"}
	if _, err := ParseAllow(good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"get /x", "OPTIONS /x", "TRACE /x", "CONNECT /x", "GET", "GET x", "GET /a/**/b", "GET /a/../b", "GET /a/./b",
		"GET /a%2fb", "GET /a b", "GET /a?b", "GET /a#b", "GET /a@b", "GET /a\\b", "GET /a/b*", "GET //x",
		"GET /" + strings.Repeat("a", 300),
	} {
		if _, err := ParseAllow([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	many := make([]string, MaxAllowEntries+1)
	for i := range many {
		many[i] = "GET /x"
	}
	if _, err := ParseAllow(many); err == nil {
		t.Fatal("an oversized allow list was accepted")
	}
}

func TestSplitPathRefusesEscapes(t *testing.T) {
	for _, bad := range []string{
		"", "x", "a/b", "//evil.example", "//evil.example/x", "/a//b", "/a/../admin", "/a/./b", "/..", "/.",
		"/a/%2e%2e/admin", "/a/%2E%2E", "/%2e", "/a%2fb", "/a%2Fb", "/a%5cb", "/a\\b", "/a%252e%252e", "/a%25",
		"/@evil.example", "/a@b", "/a%40b", "/a?b=1", "/a#frag", "/a b", "/a\tb", "/a%0d%0aX-Injected:1", "/a%00",
		"/a%zz", "/é", "/a%ff", "http://evil.example/x", "/" + strings.Repeat("a", MaxPathLen),
	} {
		if _, _, err := SplitPath(bad); !errors.Is(err, ErrShape) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	segs, trailing, err := SplitPath("/v1/my%20file/caf%C3%A9/a:b/")
	if err != nil || !trailing || strings.Join(segs, "|") != "v1|my file|café|a:b" {
		t.Fatalf("%q %v %v", segs, trailing, err)
	}
	if segs, _, err := SplitPath("/"); err != nil || segs != nil {
		t.Fatalf("root: %v %v", segs, err)
	}
}

func TestMatchAndPrepare(t *testing.T) {
	base, err := ValidateBase("https://api.example.com:8443/base/", false)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := ParseAllow([]string{"GET /v1/items/*", "POST /v1/items", "GET /v1/reports/**", "GET /"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		method, path, query, want string
		err                       error
	}{
		{"GET", "/v1/items/42", "", "https://api.example.com:8443/base/v1/items/42", nil},
		{"GET", "/v1/items/a%20b", "", "https://api.example.com:8443/base/v1/items/a%20b", nil},
		{"GET", "/v1/items/42", "a=x+y&z=1", "https://api.example.com:8443/base/v1/items/42?a=x+y&z=1", nil},
		{"GET", "/v1/items/42", "z=1&a=x+y", "", ErrShape}, // keys out of order: not what would be sent
		{"GET", "/v1/items/42", "a=x y", "", ErrShape},     // an unencoded space
		{"GET", "/v1/items/%34%32", "", "", ErrShape},      // "42", spelled so a rule on args.path would miss it
		{"GET", "/v1/items/a%2cb", "", "", ErrShape},       // lower-case hex
		{"GET", "/v1/items/a,b", "", "", ErrShape},         // canonical is a%2Cb
		{"GET", "/v1/items/a%2Cb", "", "https://api.example.com:8443/base/v1/items/a%2Cb", nil},
		{"POST", "/v1/items", "", "https://api.example.com:8443/base/v1/items", nil},
		{"GET", "/v1/reports", "", "https://api.example.com:8443/base/v1/reports", nil},
		{"GET", "/v1/reports/2026/q3/", "", "https://api.example.com:8443/base/v1/reports/2026/q3/", nil},
		{"GET", "/", "", "https://api.example.com:8443/base/", nil},
		{"DELETE", "/v1/items/42", "", "", ErrNotAllowed},
		{"GET", "/v1/items", "", "", ErrNotAllowed},
		{"GET", "/v1/items/42/extra", "", "", ErrNotAllowed},
		{"POST", "/v1/items/42", "", "", ErrNotAllowed},
		{"GET", "/v2/items/42", "", "", ErrNotAllowed},
		{"GET", "/v1/items/../../admin", "", "", ErrShape},
		{"GET", "/v1/items/%2e%2e", "", "", ErrShape},
		{"GET", "//evil.example/v1/items/1", "", "", ErrShape},
		{"GET", "/v1/items/1", "a=1#x", "", ErrShape},
		{"GET", "/v1/items/1", "a=%0d%0a", "", ErrShape},
		{"GET", "/v1/items/1", "a=1;b=2", "", ErrShape},
		{"TRACE", "/v1/items/1", "", "", ErrShape},
	}
	for _, c := range cases {
		p, err := Prepare(base, rules, Request{Method: c.method, Path: c.path, Query: c.query})
		if c.err != nil {
			if !errors.Is(err, c.err) {
				t.Errorf("%s %s ?%s: %v, want %v", c.method, c.path, c.query, err, c.err)
			}
			continue
		}
		if err != nil || p.URL.String() != c.want || p.URL.Host != "api.example.com:8443" {
			t.Errorf("%s %s ?%s: %v %v", c.method, c.path, c.query, p, err)
		}
	}
	if err := CheckShape(Request{Method: "GET", Path: "/v1/items/%34%32", Query: "b=2&a=1"}); err == nil || !strings.Contains(err.Error(), "/v1/items/42") {
		t.Fatalf("the refusal must name the canonical path: %v", err)
	}
	if err := CheckShape(Request{Method: "GET", Path: "/v1/items/42", Query: "b=2&a=1"}); err == nil || !strings.Contains(err.Error(), "a=1&b=2") {
		t.Fatalf("the refusal must name the canonical query: %v", err)
	}
	if _, err := Prepare(base, rules, Request{Method: "GET", Path: "/v1/items/1", Body: "{}"}); !errors.Is(err, ErrShape) {
		t.Fatal("a GET with a body was accepted")
	}
	if _, err := Prepare(base, rules, Request{Method: "POST", Path: "/v1/items", Body: "{}", ContentType: "text/plain\r\nX-Injected: 1"}); !errors.Is(err, ErrShape) {
		t.Fatal("a content type with a line break was accepted")
	}
	if p, err := Prepare(base, rules, Request{Method: "POST", Path: "/v1/items", Body: `{"a":1}`}); err != nil || p.ContentType != "application/json" {
		t.Fatalf("default content type: %v %v", p, err)
	}
}

func TestValidateBase(t *testing.T) {
	for _, bad := range []string{"", "api.example.com", "ftp://x/", "https://user:pw@x/", "https://x/?a=1", "https://x/#f", "https://x/a/../b", "mailto:a@b"} {
		if _, err := ValidateBase(bad, true); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ValidateBase("http://x/", false); err == nil {
		t.Fatal("plaintext accepted without the switch")
	}
	if _, err := ValidateBase("http://x/", true); err != nil {
		t.Fatal(err)
	}
}

func TestDoBoundedNoRedirectNoProxy(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
		case "/big":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(strings.Repeat("x", 100) + "é"))
		case "/bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte{0xff, 0xfe, 0x00, 0x01})
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Set-Cookie", "s=1")
			_, _ = w.Write([]byte(`{"auth":"` + r.Header.Get("Authorization") + `","n":12345678901234567890}`))
		}
	}))
	defer srv.Close()
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	t.Setenv("HTTPS_PROXY", other.URL) // ignored: the credential never goes through a proxy
	cfg := Config{Timeout: 5 * time.Second, MaxBytes: 101, CA: pool}
	base, _ := ValidateBase(srv.URL, false)
	rules, _ := ParseAllow([]string{"GET /**"})
	do := func(path string) Result {
		t.Helper()
		p, err := Prepare(base, rules, Request{Method: "GET", Path: path})
		if err != nil {
			t.Fatal(err)
		}
		res, err := cfg.Do(context.Background(), p, http.Header{"Authorization": {"Bearer s3cret"}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := do("/redirect")
	if res.Status != http.StatusFound || !strings.HasSuffix(res.Headers["location"], "/steal") || elsewhere.Load() != 0 {
		t.Fatalf("redirect: %+v, elsewhere %d", res, elsewhere.Load())
	}
	res = do("/json")
	m, ok := res.Body.(map[string]any)
	if !ok || m["auth"] != "Bearer s3cret" || res.Headers["set-cookie"] != "" || res.Truncated || elsewhere.Load() != 0 {
		t.Fatalf("json: %+v", res)
	}
	res = do("/big")
	if !res.Truncated || res.Bytes != 101 || res.Body.(string) != strings.Repeat("x", 100) {
		t.Fatalf("big: %+v", res)
	}
	res = do("/bin")
	if res.Body != nil || res.BodyOmitted != "binary" {
		t.Fatalf("bin: %+v", res)
	}
	// An untrusted certificate is refused.
	p, _ := Prepare(base, rules, Request{Method: "GET", Path: "/json"})
	if _, err := (Config{Timeout: 5 * time.Second}).Do(context.Background(), p, nil); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("untrusted certificate: %v", err)
	}
}
