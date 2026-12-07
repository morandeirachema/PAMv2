package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

const adminKey = "test-admin-key-0123456789"

type harness struct {
	t   *testing.T
	srv *httptest.Server
	st  *memstore.Memstore
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	st := memstore.New()
	s, err := api.New(st, v, auth.NewResolver(adminKey, st), api.Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return &harness{t: t, srv: srv, st: st}
}

// do issues a request with key and decodes the JSON body into out (if non-nil).
func (h *harness) do(method, path, key string, body any, out any) *http.Response {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, rd)
	if key != "" {
		req.Header.Set("X-API-Key", key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			h.t.Fatalf("%s %s: bad JSON %q: %v", method, path, raw, err)
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	return resp
}

func (h *harness) want(resp *http.Response, status int) {
	h.t.Helper()
	if resp.StatusCode != status {
		b, _ := io.ReadAll(resp.Body)
		h.t.Fatalf("%s %s: got %d want %d: %s", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, status, b)
	}
}

func TestUnauthenticated(t *testing.T) {
	h := newHarness(t)
	h.want(h.do("GET", "/api/targets", "", nil, nil), 401)
	h.want(h.do("GET", "/api/targets", "wrong", nil, nil), 401)
	h.want(h.do("GET", "/healthz", "", nil, nil), 200)
}

func TestInventoryLifecycle(t *testing.T) {
	h := newHarness(t)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "web-01", "host": "10.0.0.5"}, &tgt), 201)
	if tgt["port"].(float64) != 22 || tgt["kind"] != "ssh" {
		t.Fatalf("defaults: %v", tgt)
	}
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "web-01", "host": "x"}, nil), 409)
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "Bad_Name", "host": "x"}, nil), 400)
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "ok", "host": "x", "bogus": 1}, nil), 400)

	// Credential: created, listed without the secret, never serialized.
	var cred map[string]any
	h.want(h.do("POST", "/api/targets/1/credentials", adminKey, map[string]any{"username": "root", "secret": "hunter2"}, &cred), 201)
	if _, has := cred["secret_enc"]; has {
		t.Fatal("ciphertext serialized")
	}
	resp := h.do("GET", "/api/targets/1/credentials", adminKey, nil, nil)
	h.want(resp, 200)
	raw, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(raw), "hunter2") || strings.Contains(string(raw), "v1:") || strings.Contains(string(raw), "v2:") {
		t.Fatalf("secret material in listing: %s", raw)
	}
	c, err := h.st.GetCredential(t.Context(), int64(cred["id"].(float64)))
	if err != nil || !strings.HasPrefix(c.SecretEnc, "v2:") {
		t.Fatalf("stored credential not vaulted: %+v %v", c, err)
	}
	h.want(h.do("POST", "/api/targets/1/credentials", adminKey, map[string]any{"username": "root", "kind": "ssh_key", "secret": "not a key"}, nil), 400)

	// Humans and agents: an agent needs an existing owner.
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "bot", "owner": "ghost"}, nil), 400)
	var user struct {
		Token string `json:"token"`
		User  struct {
			ID int `json:"id"`
		} `json:"user"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "alice", "role": "approver", "groups": []string{"sre-oncall"}}, &user), 201)
	if user.Token == "" {
		t.Fatal("user token not returned once")
	}
	var agent struct {
		Key   string         `json:"key"`
		Agent map[string]any `json:"agent"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "bot2", "owner": "alice", "expires_in_days": 999999}, nil), 400) // G28
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "bot", "owner": "alice", "expires_in_days": 30}, &agent), 201)
	if agent.Key == "" || agent.Agent["expires_at"] == nil {
		t.Fatalf("agent creation: %+v", agent)
	}
	k, _ := h.st.GetAgentKeyByTokenHash(t.Context(), auth.TokenHash(agent.Key))
	if k == nil || k.Name != "bot" {
		t.Fatal("agent key not stored by hash")
	}

	// Grants bind an existing agent to a target.
	h.want(h.do("POST", "/api/targets/1/grants", adminKey, map[string]any{"agent": "nobody"}, nil), 400)
	h.want(h.do("POST", "/api/targets/1/grants", adminKey, map[string]any{"agent": "bot"}, nil), 201)
	h.want(h.do("POST", "/api/targets/1/grants", adminKey, map[string]any{"agent": "bot"}, nil), 409)

	// Disable / enable.
	var dis map[string]any
	agentID := int(agent.Agent["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/disable", agentID), adminKey, nil, &dis), 200)
	if dis["disabled"] != true {
		t.Fatal("not disabled")
	}

	// Rotation (G31): a new key works, the old one is dead, grants stay.
	var rot struct {
		Key string `json:"key"`
	}
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/rotate", agentID), adminKey, nil, &rot), 200)
	if rot.Key == "" || rot.Key == agent.Key {
		t.Fatal("rotation returned no new key")
	}
	if _, err := h.st.GetAgentKeyByTokenHash(t.Context(), auth.TokenHash(agent.Key)); err == nil {
		t.Fatal("old agent key still stored")
	}
	if k2, err := h.st.GetAgentKeyByTokenHash(t.Context(), auth.TokenHash(rot.Key)); err != nil || k2.Name != "bot" || k2.Owner != "alice" {
		t.Fatalf("rotated key: %+v %v", k2, err)
	}
	var urot struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", fmt.Sprintf("/api/users/%d/rotate", user.User.ID), adminKey, nil, &urot), 200)
	h.want(h.do("GET", "/api/targets", user.Token, nil, nil), 401) // old token dead
	user.Token = urot.Token

	// RBAC: an approver may read inventory and audit but not manage.
	h.want(h.do("GET", "/api/targets", user.Token, nil, nil), 200)
	h.want(h.do("POST", "/api/targets", user.Token, map[string]any{"name": "x", "host": "y"}, nil), 403)
	h.want(h.do("GET", "/api/agents", user.Token, nil, nil), 403)
	var me map[string]any
	h.want(h.do("GET", "/api/me", "Bearer-free", nil, &me), 401)
	h.want(h.do("GET", "/api/me", user.Token, nil, &me), 200)
	if me["role"] != "approver" {
		t.Fatalf("me: %v", me)
	}

	// Audit: every sensitive action and the denial are there, with actors.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", user.Token, nil, &evs), 200)
	seen := map[string]string{}
	for _, e := range evs {
		seen[e["action"].(string)] = e["actor"].(string)
	}
	for _, a := range []string{"target.create", "credential.create", "user.create", "agent.create", "grant.create", "agent.disable"} {
		if seen[a] != "admin" {
			t.Errorf("audit missing %s by admin: %v", a, seen)
		}
	}
	if seen["auth.denied"] != "alice" {
		t.Errorf("denial not audited under the real user: %v", seen)
	}
	for _, e := range evs {
		if strings.Contains(e["detail"].(string), "hunter2") {
			t.Fatal("secret in audit detail")
		}
	}

	// Delete cascades.
	h.want(h.do("DELETE", "/api/targets/1", adminKey, nil, nil), 204)
	creds, _ := h.st.ListCredentials(t.Context(), 0)
	grants, _ := h.st.ListGrants(t.Context(), 0)
	if len(creds) != 0 || len(grants) != 0 {
		t.Fatal("delete did not cascade")
	}
}

func TestConsoleServedOnAdminOnly(t *testing.T) {
	h := newHarness(t)
	resp := h.do("GET", "/", "", nil, nil)
	h.want(resp, 200)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("content-type %q", ct)
	}
	if resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("no CSP")
	}
	h.want(h.do("GET", "/console", "", nil, nil), 200)
}

func TestBearerHeaderForHumans(t *testing.T) {
	h := newHarness(t)
	req, _ := http.NewRequest("GET", h.srv.URL+"/api/me", nil)
	req.Header.Set("Authorization", "Bearer "+adminKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("bearer admin: %v %v", resp, err)
	}
}
