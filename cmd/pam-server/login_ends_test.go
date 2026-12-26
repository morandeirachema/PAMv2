package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/mcp/mcptest"
	"github.com/morandeirachema/pamv2/internal/agents/oauthlogin/oauthtest"
)

// TestTheServersDeletesEndALogin starts pam-server as it ships, with the agent
// broker on, connects an OAuth login by a consent at a real authorization
// server, and deletes it at the server's own routes, which know nothing of
// OAuth: the credential's, and the target's that holds one. Either way the
// refresh token is dead at the authorization server, and the row says so.
func TestTheServersDeletesEndALogin(t *testing.T) { deletesEndALogin(t, "memory") }

// TestTheServersDeletesEndALoginPostgres is the same, over a database.
func TestTheServersDeletesEndALoginPostgres(t *testing.T) { deletesEndALogin(t, rotationDB(t)) }

func deletesEndALogin(t *testing.T, databaseURL string) {
	as := oauthtest.Start(t)
	up := mcptest.Start(t, "no-static-bearer", mcptest.Tool{Name: "query", Description: "search the notes", Schema: map[string]any{"type": "object"}})
	up.Protect(as.Guard(up.URL), as.ResourceMetadata(up.URL, "notes.read"))

	setMinimalEnv(t)
	listen := freeAddr(t)
	t.Setenv("PAM_LISTEN_ADDR", listen)
	t.Setenv("PAM_DATABASE_URL", databaseURL)
	t.Setenv("PAM_AGENT_BROKER_LISTEN_ADDR", freeAddr(t))
	t.Setenv("PAM_API_KEY_MODE", "always")
	t.Setenv("PAM_UPSTREAM_ALLOW_HTTP", "true")
	t.Setenv("PAM_PUBLIC_URL", "http://"+listen+"/agents")
	t.Setenv("PAM_POLICY_FILE", writeTemp(t, "policy.yaml", lineagePolicy))
	t.Setenv("PAM_SSH_HOST_KEY", filepath.Join(t.TempDir(), "host.pem"))
	done := make(chan error, 1)
	go func() { done <- run() }()
	s := &lineageServer{t: t, base: "http://" + listen}
	waitHealthz(t, http.DefaultClient, s.base+"/agents/healthz")
	defer shutDown(t, done)
	admin := os.Getenv("PAM_API_KEY")

	var target struct{ ID int64 }
	s.must("POST", "/agents/api/targets", admin, map[string]any{"name": "notes", "kind": "mcp", "url": up.URL}, &target)
	// connect runs one login, in one browser, and returns its credential.
	connect := func() int64 {
		t.Helper()
		req, _ := http.NewRequest("POST", fmt.Sprintf("%s/agents/api/targets/%d/oauth/start", s.base, target.ID), strings.NewReader("{}"))
		req.Header.Set("X-API-Key", admin)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var started struct {
			URL string `json:"authorization_url"`
		}
		if json.Unmarshal(raw, &started) != nil || started.URL == "" {
			t.Fatalf("the start: %d %s", resp.StatusCode, raw)
		}
		back, err := url.Parse(as.Consent(t, started.URL, "acct-shared"))
		if err != nil {
			t.Fatal(err)
		}
		visit, _ := http.NewRequest("GET", back.String(), nil)
		for _, c := range resp.Cookies() {
			visit.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		}
		landed, err := http.DefaultClient.Do(visit)
		if err != nil {
			t.Fatal(err)
		}
		defer landed.Body.Close()
		if page, _ := io.ReadAll(landed.Body); landed.StatusCode != http.StatusOK {
			t.Fatalf("the callback: %d %s", landed.StatusCode, page)
		}
		var creds []struct{ ID int64 }
		s.must("GET", fmt.Sprintf("/agents/api/targets/%d/credentials", target.ID), admin, nil, &creds)
		if len(creds) != 1 || as.LiveRefresh() != 1 {
			t.Fatalf("connected: %d credentials, %d live refresh tokens", len(creds), as.LiveRefresh())
		}
		return creds[0].ID
	}
	recorded := func(action, detail string) {
		t.Helper()
		var rows []struct{ Action, Detail string }
		s.must("GET", "/api/audit?action="+action, admin, nil, &rows)
		for _, r := range rows {
			if r.Action == action && r.Detail == detail {
				return
			}
		}
		t.Errorf("no %s row says %q: %v", action, detail, rows)
	}

	id := connect()
	s.must("DELETE", fmt.Sprintf("/api/credentials/%d", id), admin, nil, nil)
	if as.LiveRefresh() != 0 || as.Revocations() != 1 {
		t.Errorf("the login outlived its credential: %d live refresh tokens, %d revocations", as.LiveRefresh(), as.Revocations())
	}
	recorded("credential.delete", fmt.Sprintf("%d kind:oauth_login revoked_at_server:true", id))

	as.RevokeAccount("acct-shared") // so that the target's case is judged alone
	before := as.Revocations()
	connect()
	s.must("DELETE", fmt.Sprintf("/api/targets/%d", target.ID), admin, nil, nil)
	if as.LiveRefresh() != 0 || as.Revocations() != before+1 {
		t.Errorf("the login outlived its target: %d live refresh tokens, %d revocations", as.LiveRefresh(), as.Revocations()-before)
	}
	recorded("target.delete", fmt.Sprintf("%d logins_revoked:1", target.ID))
}
