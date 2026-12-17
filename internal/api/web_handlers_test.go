package api_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
)

// TestAWebTargetAndItsLink (PAMv2's Phase 30): a web target needs a login
// setting that parses, and only a web target holds one; the link is minted
// only when the listener is on, only for a web target and a credential the
// caller may use, holds a token the API itself refuses, and is on record.
func TestAWebTargetAndItsLink(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{WebPublicURL: "https://pam.example:8443/"})
	mk := func(body map[string]any) (int, map[string]any) {
		code, d := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, body)
		if code != http.StatusCreated {
			return code, nil
		}
		return code, jsonMap(t, d)
	}
	base := func(extra map[string]any) map[string]any {
		b := map[string]any{"name": "grafana-01", "host": "10.0.0.20", "port": 443, "os_type": "linux", "protocol": "web"}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	for _, bad := range []map[string]any{
		base(nil),
		base(map[string]any{"web_login": "token"}),
		base(map[string]any{"web_login": "header:Cookie"}),
		{"name": "ssh-01", "host": "10.0.0.21", "port": 22, "os_type": "linux", "protocol": "ssh", "web_login": "basic"},
	} {
		if code, _ := mk(bad); code != http.StatusUnprocessableEntity {
			t.Fatalf("%v: %d, want 422", bad, code)
		}
	}
	code, tg := mk(base(map[string]any{"web_login": "form:/login:user:password"}))
	if code != http.StatusCreated || tg["web_login"] != "form:/login:user:password" {
		t.Fatalf("a web target: %d %v", code, tg)
	}
	id := int64(tg["id"].(float64))
	if c, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": id, "username": "admin", "secret": "pw"}); c != http.StatusCreated {
		t.Fatalf("its credential: %d %s", c, d)
	}
	code, d := do(t, srv, http.MethodPost, "/api/web-token", testAPIKey, map[string]any{"target_id": id})
	if code != http.StatusOK {
		t.Fatalf("a link: %d %s", code, d)
	}
	link, _ := url.Parse(jsonMap(t, d)["url"].(string))
	if link.Scheme != "https" || link.Host != "pam.example:8443" || link.Path != "/_pam/open" || link.Query().Get("u") != "admin" {
		t.Fatalf("the link: %v", link)
	}
	tok := link.Query().Get("t")
	if c, _ := do(t, srv, http.MethodGet, "/api/targets", tok, nil); c != http.StatusForbidden {
		t.Fatalf("a web token at the API: %d, want 403", c)
	}
	wantAudit(t, st, "web.token", "target:grafana-01", "cred_user:admin")
	wantAudit(t, st, "authz.denied", "reason:web-only-token")
	// Not a web target.
	code, sd := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{"name": "ssh-02", "host": "10.0.0.22", "port": 22, "os_type": "linux", "protocol": "ssh"})
	if code != http.StatusCreated {
		t.Fatal(code)
	}
	if c, _ := do(t, srv, http.MethodPost, "/api/web-token", testAPIKey, map[string]any{"target_id": int64(jsonMap(t, sd)["id"].(float64))}); c != http.StatusUnprocessableEntity {
		t.Fatalf("a link to an ssh target: %d", c)
	}
	// A person with no grant on it, once it is granted to somebody else.
	seedUser(t, srv, "bob", "user")
	if c, b := do(t, srv, http.MethodPost, "/api/targets/"+itoa(id)+"/grants", testAPIKey, map[string]any{"subject_type": "user", "subject": "bob"}); c != http.StatusCreated {
		t.Fatalf("a grant: %d %s", c, b)
	}
	user := seedUser(t, srv, "uma", "user")
	if c, _ := do(t, srv, http.MethodPost, "/api/web-token", user, map[string]any{"target_id": id}); c != http.StatusForbidden {
		t.Fatalf("a person with no grant: %d", c)
	}
	// With the listener off there is no link.
	off, _ := newTestServerOpts(t, nil, api.Options{})
	if c, b := do(t, off, http.MethodPost, "/api/web-token", testAPIKey, map[string]any{"target_id": id}); c != http.StatusNotFound || !strings.Contains(string(b), "PAM_WEB_ADDR") {
		t.Fatalf("with the listener off: %d %s", c, b)
	}
}
