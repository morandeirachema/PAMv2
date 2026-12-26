package api_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/httpexec"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/internal/agents/mcp"
	"github.com/morandeirachema/pamv2/internal/agents/mcp/mcptest"
	"github.com/morandeirachema/pamv2/internal/agents/oauthlogin/oauthtest"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// Phase 48 — upstreams that need a login.

const (
	loginPublicURL = "https://pam.example.test"
	loginPolicy    = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: creds
    tool: list_credentials
    effect: allow
  - id: hand-on
    tool: delegate
    effect: allow
  - id: notes
    tool: notes__query
    effect: allow
  - id: notes-leak
    tool: notes__leak
    effect: allow
  - id: api
    tool: http_call
    effect: allow
`
)

var loginStateKey = []byte("oauth-state-key-0123456789abcdef")

// loginRig is PAMvMCP in front of an upstream MCP server that admits only
// access tokens its own authorization server minted for it.
type loginRig struct {
	*mcpHarness
	as  *oauthtest.Server
	up  *mcptest.Server
	tid int // the notes target
	// cookies are the browser's halves of the logins started (Phase 53), by
	// state: browse presents the one of the login a callback belongs to, as
	// the browser that started it would.
	cookies map[string]*http.Cookie
}

func loginOptions(o *api.Options) {
	o.Upstream = mcp.ClientConfig{AllowHTTP: true}
	o.PublicURL, o.OAuthStateKey = loginPublicURL, loginStateKey
}

func newLoginRig(t *testing.T, userLogin bool, tweak func(*api.Options)) *loginRig {
	t.Helper()
	as := oauthtest.Start(t)
	up := mcptest.Start(t, "the-static-bearer-is-not-accepted",
		mcptest.Tool{Name: "query", Description: "search the notes", Schema: querySchema},
		mcptest.Tool{Name: "leak", Description: "echoes its request", Schema: map[string]any{"type": "object"}})
	up.Protect(as.Guard(up.URL), as.ResourceMetadata(up.URL, "notes.read"))
	h := newMCPHarnessWith(t, loginPolicy, func(o *api.Options) {
		loginOptions(o)
		if tweak != nil {
			tweak(o)
		}
	})
	r := &loginRig{mcpHarness: h, as: as, up: up, cookies: map[string]*http.Cookie{}}
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "notes", "kind": "mcp", "url": up.URL, "user_login": userLogin}, &tgt), 201)
	r.tid = int(tgt["id"].(float64))
	if (tgt["user_login"] == true) != userLogin {
		t.Fatalf("the target: %v", tgt)
	}
	for _, agent := range []string{"bot", "rogue"} {
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", r.tid), adminKey, map[string]any{"agent": agent}, nil), 201)
	}
	return r
}

// start asks for a login and returns the HTTP status and the answer; the
// browser keeps the cookie it was given.
func (r *loginRig) start(h *mcpHarness, key string, tid int, body map[string]any) (int, map[string]any) {
	r.t.Helper()
	var out map[string]any
	resp := h.do("POST", fmt.Sprintf("/api/targets/%d/oauth/start", tid), key, body, &out)
	r.keep(resp, out)
	return resp.StatusCode, out
}

// startMine is a human starting their own login (Phase 53).
func (r *loginRig) startMine(h *mcpHarness, key string, body map[string]any) (int, map[string]any) {
	r.t.Helper()
	var out map[string]any
	resp := h.do("POST", "/api/me/logins", key, body, &out)
	r.keep(resp, out)
	return resp.StatusCode, out
}

func (r *loginRig) keep(resp *http.Response, out map[string]any) {
	raw, _ := out["authorization_url"].(string)
	u, err := url.Parse(raw)
	if resp.StatusCode != 200 || err != nil {
		return
	}
	for _, c := range resp.Cookies() {
		if strings.HasPrefix(c.Name, "pamvmcp_login_") {
			r.cookies[u.Query().Get("state")] = c
		}
	}
}

// connectMine runs a whole login of the human whose key it is, as account.
func (r *loginRig) connectMine(key string, body map[string]any, account string) map[string]any {
	r.t.Helper()
	code, out := r.startMine(r.mcpHarness, key, body)
	if code != 200 {
		r.t.Fatalf("start: %d %v", code, out)
	}
	if status, page, _ := r.browse(r.mcpHarness, r.as.Consent(r.t, out["authorization_url"].(string), account)); status != 200 || !strings.Contains(page, "Connected: ") {
		r.t.Fatalf("callback: %d %s", status, page)
	}
	return out
}

// browse requests a callback URL the authorization server sent the browser to,
// at the replica that the public address reaches, and returns the status, the
// page and its headers.
func (r *loginRig) browse(h *mcpHarness, callback string) (int, string, http.Header) {
	r.t.Helper()
	u, _ := url.Parse(callback)
	return r.browseWith(h, callback, r.cookies[u.Query().Get("state")])
}

// browseWith is browse from a browser that holds cookie, or none.
func (r *loginRig) browseWith(h *mcpHarness, callback string, cookie *http.Cookie) (int, string, http.Header) {
	r.t.Helper()
	if !strings.HasPrefix(callback, loginPublicURL+"/api/oauth/callback?") {
		r.t.Fatalf("the browser was sent to %s", callback)
	}
	req, _ := http.NewRequest("GET", h.srv.URL+strings.TrimPrefix(callback, loginPublicURL), nil)
	if cookie != nil {
		req.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

// connect runs a whole login as account and returns the start's answer.
func (r *loginRig) connect(tid int, body map[string]any, account string) map[string]any {
	r.t.Helper()
	code, out := r.start(r.mcpHarness, adminKey, tid, body)
	if code != 200 {
		r.t.Fatalf("start: %d %v", code, out)
	}
	if status, page, _ := r.browse(r.mcpHarness, r.as.Consent(r.t, out["authorization_url"].(string), account)); status != 200 || !strings.Contains(page, "Connected: ") {
		r.t.Fatalf("callback: %d %s", status, page)
	}
	return out
}

func (r *loginRig) credentials(tid int) []map[string]any {
	r.t.Helper()
	var creds []map[string]any
	r.want(r.do("GET", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, nil, &creds), 200)
	return creds
}

// noSecrets fails if text holds anything the authorization server issued.
func (r *loginRig) noSecrets(where, text string) {
	r.t.Helper()
	for _, s := range r.as.Secrets() {
		if strings.Contains(text, s) {
			r.t.Fatalf("%s carries a secret of the authorization server (%s…): %.300s", where, s[:6], text)
		}
	}
}

// recordIsClean checks the chain, the trail and the stored arguments.
func (r *loginRig) recordIsClean() {
	r.t.Helper()
	for _, ev := range mustChain(r.t, r.mcpHarness) {
		r.noSecrets("a chain row", ev.Detail)
	}
	evs, err := r.st.ListAudit(r.t.Context(), 5000)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, ev := range evs {
		r.noSecrets("a trail row ("+ev.Action+")", ev.Detail)
	}
}

func (r *loginRig) trail(action, contains string) int {
	r.t.Helper()
	evs, err := r.st.ListAudit(r.t.Context(), 5000)
	if err != nil {
		r.t.Fatal(err)
	}
	n := 0
	for _, ev := range evs {
		if ev.Action == action && strings.Contains(ev.Detail, contains) {
			n++
		}
	}
	return n
}

// loginReplica is a second server over the same store with the same login
// settings, as a replica behind the same public address has.
func loginReplica(t *testing.T, h *mcpHarness) *mcpHarness {
	t.Helper()
	b := newBrokerOver(t, h.st, loginPolicy)
	opts := api.Options{Version: "test-b", Agents: h.verifier, Broker: b, SessionKey: []byte("0123456789abcdef0123456789abcdef")}
	loginOptions(&opts)
	s, err := api.New(h.st, h.vault, h.resolver, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return &mcpHarness{harness: &harness{t: t, srv: srv, st: h.st}, server: s, broker: b, vault: h.vault, verifier: h.verifier, resolver: h.resolver, botKey: h.botKey, rogueKey: h.rogueKey}
}

// TestOAuthLogin: an upstream that takes no bearer is connected by one
// consent, and from then on an agent reaches it with a token it never sees.
func TestOAuthLogin(t *testing.T) {
	r := newLoginRig(t, false, nil)
	a := r.mcpHarness
	b := loginReplica(t, a)
	path := fmt.Sprintf("/api/targets/%d", r.tid)
	var carol struct {
		Token string `json:"token"`
	}
	a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "auditor"}, &carol), 201)

	var targets []map[string]any
	a.want(a.do("GET", "/api/targets", adminKey, nil, &targets), 200)
	sshID := 0
	for _, x := range targets {
		if x["name"] == "web-01" {
			sshID = int(x["id"].(float64))
		}
	}
	// Who may start a login, on what, and with what.
	for why, c := range map[string]struct {
		key  string
		tid  int
		body map[string]any
		want int
	}{
		"an auditor":                          {carol.Token, r.tid, nil, 403},
		"an agent":                            {a.botKey, r.tid, nil, 401},
		"an ssh target":                       {adminKey, sshID, nil, 400},
		"a target that does not exist":        {adminKey, 999999, nil, 404},
		"a user on a target without them":     {adminKey, r.tid, map[string]any{"user": "alice"}, 400},
		"a secret with no client":             {adminKey, r.tid, map[string]any{"client_secret": "s3cret-s3cret"}, 400},
		"a server the resource does not list": {adminKey, r.tid, map[string]any{"authorization_server": "https://elsewhere.example"}, 502},
	} {
		if code, out := r.start(a, c.key, c.tid, c.body); code != c.want {
			t.Fatalf("%s: %d %v, want %d", why, code, out, c.want)
		}
	}
	// A secret in a request never makes a login.
	a.want(a.do("POST", path+"/credentials", adminKey, map[string]any{"kind": "oauth_login", "secret": "a-refresh-token-from-somewhere"}, nil), 400)

	// The start: discovery from the upstream's 401, registration, and the URL.
	code, out := r.start(a, adminKey, r.tid, nil)
	if code != 200 || out["registered"] != true || out["client_id"] != "dyn-001" || out["authorization_server"] != r.as.URL ||
		out["token_endpoint"] != r.as.URL+"/token" || out["redirect_uri"] != loginPublicURL+"/api/oauth/callback" || out["for_user"] != "" {
		t.Fatalf("start: %d %v", code, out)
	}
	authURL, _ := url.Parse(out["authorization_url"].(string))
	q := authURL.Query()
	if !strings.HasPrefix(authURL.String(), r.as.URL+"/authorize?") || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 ||
		q.Get("resource") != r.up.URL || q.Get("scope") != "notes.read" || q.Get("client_id") != "dyn-001" || !strings.HasPrefix(q.Get("state"), "pol1.") {
		t.Fatalf("the authorization request: %v", q)
	}
	state := q.Get("state")
	// Pending: a credential that can open nothing, and says so.
	creds := r.credentials(r.tid)
	if len(creds) != 1 || creds[0]["kind"] != "oauth_login" || creds[0]["connected_at"] != nil || creds[0]["client_id"] != "dyn-001" ||
		creds[0]["token_url"] != r.as.URL+"/token" || creds[0]["revoke_url"] != r.as.URL+"/revoke" || creds[0]["resource"] != r.up.URL {
		t.Fatalf("the pending credential: %v", creds)
	}
	var pinFail map[string]any
	a.want(a.do("POST", path+"/pin", adminKey, nil, &pinFail), 502)
	if !strings.Contains(fmt.Sprint(pinFail["error"]), "has not been completed") {
		t.Fatalf("pinning before the consent: %v", pinFail)
	}
	// A second start replaces a pending login; the first one's state is dead.
	// It keeps the client the first registered (gap G68).
	registered := r.as.Registrations()
	code, out = r.start(a, adminKey, r.tid, nil)
	if code != 200 || out["client_id"] != "dyn-001" || out["registered"] != false || len(r.credentials(r.tid)) != 1 || r.as.Registrations() != registered {
		t.Fatalf("restart: %d %v (%d registrations)", code, out, r.as.Registrations()-registered)
	}
	stale := r.as.Consent(t, authURL.String(), "acct-shared")
	if status, page, _ := r.browse(a, stale); status != 404 || !strings.Contains(page, "not valid") {
		t.Fatalf("the replaced login's callback: %d %s", status, page)
	}

	// The consent. The browser's request arrives eight times at once, on both
	// replicas (a double click, a retry, a prefetch): the state is spent by
	// exactly one, and the seven that lose must not undo what it connected,
	// which a second exchange of the same code, refused by the server, would.
	back := r.as.Consent(t, out["authorization_url"].(string), "acct-shared")
	type landed struct {
		status int
		page   string
		hdr    http.Header
	}
	arrivals := make(chan landed, 8)
	backURL, _ := url.Parse(back)
	browser := r.cookies[backURL.Query().Get("state")] // the same browser, eight times
	var landing sync.WaitGroup
	for i := range 8 {
		h := b
		if i%2 == 1 {
			h = a
		}
		landing.Add(1)
		go func() {
			defer landing.Done()
			req, _ := http.NewRequest("GET", h.srv.URL+strings.TrimPrefix(back, loginPublicURL), nil)
			req.AddCookie(&http.Cookie{Name: browser.Name, Value: browser.Value})
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				arrivals <- landed{status: -1}
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			arrivals <- landed{resp.StatusCode, string(body), resp.Header}
		}()
	}
	landing.Wait()
	close(arrivals)
	var page string
	var hdr http.Header
	won := 0
	for l := range arrivals {
		switch l.status {
		case 200:
			won++
			page, hdr = l.page, l.hdr
		case 404:
		default:
			t.Fatalf("a callback answered %d: %s", l.status, l.page)
		}
	}
	if won != 1 || !strings.Contains(page, "Connected: notes") || !strings.Contains(hdr.Get("Content-Security-Policy"), "default-src 'none'") ||
		hdr.Get("Cache-Control") != "no-store" || hdr.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("eight callbacks at once: %d completed; page %s %v", won, page, hdr)
	}
	r.noSecrets("the page", page)
	if got := r.credentials(r.tid); len(got) != 1 || got[0]["connected_at"] == nil {
		t.Fatalf("the callbacks that lost undid the connection: %v", got)
	}
	// The state worked once; a forged one, and one never minted, are the same refusal.
	forged := strings.Replace(back, state[:12], "pol1.AAAAAAA", 1)
	for why, cb := range map[string]string{"a second use": back, "a forged state": forged, "no state": loginPublicURL + "/api/oauth/callback?code=x"} {
		if status, page, _ := r.browse(a, cb); status != 404 || !strings.Contains(page, "not valid") {
			t.Fatalf("%s: %d %s", why, status, page)
		}
	}
	creds = r.credentials(r.tid)
	if len(creds) != 1 || creds[0]["connected_at"] == nil || creds[0]["scope"] != "notes.read" || creds[0]["rotated_at"] != nil {
		t.Fatalf("the connected credential: %v", creds)
	}
	r.noSecrets("the credential listing", fmt.Sprint(creds))
	credID := int(creds[0]["id"].(float64))
	if code, out := r.start(a, adminKey, r.tid, nil); code != 409 {
		t.Fatalf("a second login on a connected target: %d %v", code, out)
	}
	a.want(a.do("POST", path+"/credentials", adminKey, map[string]any{"kind": "bearer", "secret": "another-credential"}, nil), 409)

	// Pin and call: the upstream sees an access token of the consenting
	// account, and the agent's key never.
	a.want(a.do("POST", path+"/pin", adminKey, nil, nil), 200)
	res := call(a, a.botKey, "notes__query", map[string]any{"sql": "select 1"})
	if res["status"] != "executed" {
		t.Fatalf("the call: %v", res)
	}
	calls := r.up.Calls()
	last := calls[len(calls)-1]
	if r.as.Account(last.Auth) != "acct-shared" || strings.Contains(last.Auth, a.botKey) {
		t.Fatalf("the upstream saw %q", last.Auth)
	}
	// An upstream that echoes its request hands the agent nothing.
	leak := call(a, a.botKey, "notes__leak", map[string]any{})
	if leak["status"] != "executed" || !strings.Contains(leak["text"].(string), "[redacted]") {
		t.Fatalf("the echo: %v", leak)
	}
	r.noSecrets("an echoed result", leak["text"].(string))
	// One exchange, on whichever replica won the callback. If that was the
	// other one, this replica held no token and minted its first from the
	// vault: one refresh. Every call since rode that token.
	rotated := fmt.Sprintf("target:notes cred:%d for:shared", credID)
	reqs := r.as.Requests()
	refreshes := len(reqs) - 1
	if reqs[0].Grant != "authorization_code" || refreshes > 1 || r.trail(store.ActionOAuthTokenRotated, rotated) != refreshes {
		t.Fatalf("token requests: %+v, %d rotations on record", reqs, r.trail(store.ActionOAuthTokenRotated, rotated))
	}
	for _, req := range reqs {
		if !req.OK || req.Auth != "basic" || req.Resource != r.up.URL || req.ClientID != "dyn-001" { // the client the restart kept (gap G68)
			t.Fatalf("a token request: %+v", req)
		}
	}

	// The access token ends: the upstream's 401 forgets it, one refresh mints
	// the next, and the refresh token the server rotated is the one in the vault.
	r.as.ExpireAccess()
	if res := call(a, a.botKey, "notes__query", map[string]any{"sql": "select 2"}); res["status"] != "executed" {
		t.Fatalf("after the access token expired: %v", res)
	}
	if creds := r.credentials(r.tid); creds[0]["rotated_at"] == nil {
		t.Fatalf("the rotated refresh token was not stored: %v", creds)
	}
	if r.trail(store.ActionOAuthTokenRotated, rotated) != refreshes+1 || r.trail(store.ActionUpstreamTokenRefreshed, "target:notes") != 1 || len(r.as.Requests()) != len(reqs)+1 {
		t.Fatalf("the refresh is not on record: %d rotations, %d token requests", r.trail(store.ActionOAuthTokenRotated, rotated), len(r.as.Requests()))
	}
	// The other replica has no token of its own: it mints one from what the
	// first left in the vault, not from anything it remembers.
	if res := call(b, a.botKey, "notes__query", map[string]any{"sql": "select 3"}); res["status"] != "executed" {
		t.Fatalf("on the other replica: %v", res)
	}
	// And the first, when its token ends again, from what the second left.
	r.as.ExpireAccess()
	if res := call(a, a.botKey, "notes__query", map[string]any{"sql": "select 4"}); res["status"] != "executed" {
		t.Fatalf("back on the first replica: %v", res)
	}
	// Twelve calls at once across both replicas, every token expired: a server
	// that ends a consent when a spent refresh token is shown again would end
	// this one if two refreshes ever presented the same token.
	r.as.ExpireAccess()
	var wg sync.WaitGroup
	results := make(chan string, 12)
	for i := range 12 {
		h := a
		if i%2 == 1 {
			h = b
		}
		sid := h.initialize(a.botKey)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, out := h.rpc(a.botKey, sid, "", "tools/call", map[string]any{"name": "notes__query", "arguments": map[string]any{"sql": fmt.Sprintf("select %d", 10+i)}})
			status := "no answer"
			if out != nil && out["result"] != nil {
				status, _ = out["result"].(map[string]any)["structuredContent"].(map[string]any)["status"].(string)
			}
			results <- status
		}()
	}
	wg.Wait()
	close(results)
	for status := range results {
		if status != "executed" {
			t.Fatalf("a concurrent call ended %q", status)
		}
	}
	if r.as.LiveRefresh() != 1 {
		t.Fatalf("%d live refresh tokens at the server, want the one in the vault", r.as.LiveRefresh())
	}
	for _, req := range r.as.Requests() {
		if !req.OK {
			t.Fatalf("a token request was refused: %+v", req)
		}
	}
	r.as.ExpireAccess()
	if res := call(b, a.botKey, "notes__query", map[string]any{"sql": "select 99"}); res["status"] != "executed" {
		t.Fatalf("the consent did not survive the concurrent refreshes: %v", res)
	}
	r.recordIsClean()

	// The record of the login itself.
	// The refusals are on record once a minute per address and per replica,
	// however many there were: here one or two rows for eleven refusals.
	refused := r.trail(store.ActionOAuthLoginRefused, "")
	if r.trail(store.ActionOAuthLoginStarted, "target:notes") != 2 || r.trail(store.ActionOAuthLoginCompleted, fmt.Sprintf("target:notes cred:%d for:shared client_id:\"dyn-001\"", credID)) != 1 ||
		refused < 1 || refused > 2 || r.trail(store.ActionOAuthLoginFailed, "stage:discovery") != 1 || r.trail(store.ActionOAuthLoginFailed, "stage:exchange") != 0 {
		t.Fatalf("the login's rows: started %d completed %d refused %d failed %d", r.trail(store.ActionOAuthLoginStarted, ""), r.trail(store.ActionOAuthLoginCompleted, ""),
			r.trail(store.ActionOAuthLoginRefused, ""), r.trail(store.ActionOAuthLoginFailed, ""))
	}

	// The account's owner ends the consent at the server: the next refresh
	// says so, and the agent is told what to ask for.
	r.as.RevokeAccount("acct-shared")
	r.as.ExpireAccess()
	lost := call(a, a.botKey, "notes__query", map[string]any{"sql": "select 5"})
	if lost["status"] != "failed" || !strings.Contains(lost["reason"].(string), "no longer valid at its authorization server") {
		t.Fatalf("after the consent was revoked at the server: %v", lost)
	}
	r.noSecrets("the refusal", lost["text"].(string))
	if r.trail(store.ActionUpstreamTokenFailed, "target:notes") == 0 {
		t.Fatal("the lost connection is not on record")
	}

	// Deleting the credential ends it at the server too, and frees the target.
	before := r.as.Revocations()
	a.want(a.do("DELETE", fmt.Sprintf("/api/credentials/%d", credID), adminKey, nil, nil), 204)
	if r.as.Revocations() != before+1 || len(r.credentials(r.tid)) != 0 || r.trail("credential.delete", fmt.Sprintf("cred:%d", credID)) != 1 ||
		r.trail("credential.delete", "kind:oauth_login for:shared revoked_at_server:true") != 1 {
		t.Fatalf("the deletion: %d revocations (was %d), %d credentials", r.as.Revocations(), before, len(r.credentials(r.tid)))
	}
	if res := call(a, a.botKey, "notes__query", map[string]any{"sql": "select 6"}); res["status"] != "failed" {
		t.Fatalf("a call with no connection: %v", res)
	}
	r.connect(r.tid, nil, "acct-shared")
	if res := call(a, a.botKey, "notes__query", map[string]any{"sql": "select 7"}); res["status"] != "executed" {
		t.Fatalf("after connecting again: %v", res)
	}
	// Deleting the target revokes what it held.
	before = r.as.Revocations()
	a.want(a.do("DELETE", path, adminKey, nil, nil), 204)
	if r.as.Revocations() != before+1 || r.trail("target.delete", "logins_revoked:1") != 1 {
		t.Fatalf("the target's deletion revoked %d logins", r.as.Revocations()-before)
	}
	r.recordIsClean()
}

// TestAReviewEndsTheLoginItDeletes: a reviewer who revokes an old login in the
// access review ends it at its authorization server, as deleting it does.
func TestAReviewEndsTheLoginItDeletes(t *testing.T) {
	r := newLoginRig(t, false, func(o *api.Options) { o.ReviewCredAge = time.Nanosecond })
	r.connect(r.tid, nil, "acct-shared")
	id := int(r.credentials(r.tid)[0]["id"].(float64))
	if r.as.LiveRefresh() != 1 {
		t.Fatalf("%d live refresh tokens after the consent", r.as.LiveRefresh())
	}
	var out map[string]any
	r.want(r.do("POST", fmt.Sprintf("/api/reviews/credential_old/%d/revoke", id), adminKey, nil, &out), 200)
	if out["action"] != "credential_deleted" || len(r.credentials(r.tid)) != 0 {
		t.Fatalf("the revoke: %v", out)
	}
	if r.as.LiveRefresh() != 0 || r.as.Revocations() != 1 {
		t.Fatalf("the login outlived its deletion: %d live refresh tokens at the server, %d revocations", r.as.LiveRefresh(), r.as.Revocations())
	}
	if r.trail("credential.delete", fmt.Sprintf("cred:%d", id)) != 1 || r.trail("credential.delete", "kind:oauth_login for:shared revoked_at_server:true") != 1 {
		t.Fatal("the row does not say the login ended at its server")
	}

	// One that cannot be ended is deleted all the same, and counted as such.
	r.connect(r.tid, nil, "acct-shared")
	if err := r.st.SetCredentialSecret(t.Context(), int64(r.credentials(r.tid)[0]["id"].(float64)), "v2:unreadable"); err != nil {
		t.Fatal(err)
	}
	r.want(r.do("DELETE", fmt.Sprintf("/api/targets/%d", r.tid), adminKey, nil, nil), 204)
	if r.as.LiveRefresh() != 1 || r.trail("target.delete", "logins_not_revoked:1") != 1 {
		t.Fatalf("a login that could not be ended: %d live refresh tokens, and the target's row does not count it", r.as.LiveRefresh())
	}
}

// TestOAuthLoginFailures: a login that does not end in a consent connects
// nothing, leaves no credential behind, and says why.
func TestOAuthLoginFailures(t *testing.T) {
	r := newLoginRig(t, false, nil)
	a := r.mcpHarness

	// No public address: nowhere for the server to send the browser back to.
	bare := newMCPHarnessWith(t, loginPolicy, func(o *api.Options) { o.Upstream = mcp.ClientConfig{AllowHTTP: true} })
	var tgt map[string]any
	bare.want(bare.do("POST", "/api/targets", adminKey, map[string]any{"name": "notes", "kind": "mcp", "url": r.up.URL}, &tgt), 201)
	var e map[string]any
	bare.want(bare.do("POST", fmt.Sprintf("/api/targets/%d/oauth/start", int(tgt["id"].(float64))), adminKey, nil, &e), 409)
	if !strings.Contains(fmt.Sprint(e["error"]), "PAM_PUBLIC_URL") {
		t.Fatalf("without a public address: %v", e)
	}

	// The human refuses.
	_, out := r.start(a, adminKey, r.tid, nil)
	status, page, _ := r.browse(a, r.as.Deny(t, out["authorization_url"].(string)))
	if status != 502 || !strings.Contains(page, "did not grant the login") || len(r.credentials(r.tid)) != 0 || r.trail(store.ActionOAuthLoginFailed, "stage:consent") != 1 {
		t.Fatalf("a refused consent: %d %s, %d credentials", status, page, len(r.credentials(r.tid)))
	}
	// A server that issues no refresh token: a connection that could not last.
	r.as.NoRefresh = true
	_, out = r.start(a, adminKey, r.tid, nil)
	status, page, _ = r.browse(a, r.as.Consent(t, out["authorization_url"].(string), "acct"))
	if status != 502 || !strings.Contains(page, "no refresh token") || len(r.credentials(r.tid)) != 0 {
		t.Fatalf("no refresh token: %d %s", status, page)
	}
	r.as.NoRefresh = false

	// A code obtained for one login cannot complete another: the verifier is
	// the state's own, and the server holds the code to its challenge.
	var second map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "notes-2", "kind": "mcp", "url": r.up.URL}, &second), 201)
	tid2 := int(second["id"].(float64))
	_, first := r.start(a, adminKey, r.tid, nil)
	_, other := r.start(a, adminKey, tid2, nil)
	cb1, _ := url.Parse(r.as.Consent(t, first["authorization_url"].(string), "victim"))
	cb2, _ := url.Parse(r.as.Consent(t, other["authorization_url"].(string), "attacker"))
	q := cb1.Query()
	q.Set("code", cb2.Query().Get("code"))
	cb1.RawQuery = q.Encode()
	status, page, _ = r.browse(a, cb1.String())
	if status != 502 || !strings.Contains(page, "refused the code") || len(r.credentials(r.tid)) != 0 {
		t.Fatalf("another login's code: %d %s", status, page)
	}

	// A login nobody completes expires, and its pending credential with it.
	if code, _ := r.start(a, adminKey, r.tid, nil); code != 200 || len(r.credentials(r.tid)) != 1 {
		t.Fatal("a pending login")
	}
	if n, err := api.SweepOAuthLogins(t.Context(), a.st, time.Now()); err != nil || n != 0 {
		t.Fatalf("swept a login inside its window: %d %v", n, err)
	}
	if n, err := api.SweepOAuthLogins(t.Context(), a.st, time.Now().Add(13*time.Minute)); err != nil || n != 2 { // this one, and notes-2's
		t.Fatalf("the sweep: %d %v", n, err)
	}
	if len(r.credentials(r.tid)) != 0 || len(r.credentials(tid2)) != 0 || r.trail(store.ActionOAuthLoginExpired, "target:notes ") != 1 {
		t.Fatalf("after the sweep: %v", r.credentials(r.tid))
	}
	// A connected login outlives the sweep of its own spent row.
	r.connect(r.tid, nil, "acct")
	if n, err := api.SweepOAuthLogins(t.Context(), a.st, time.Now().Add(time.Hour)); err != nil || n != 0 || len(r.credentials(r.tid)) != 1 || r.credentials(r.tid)[0]["connected_at"] == nil {
		t.Fatalf("the sweep took a connected login: %d %v", n, err)
	}
	a.want(a.do("DELETE", fmt.Sprintf("/api/credentials/%d", int(r.credentials(r.tid)[0]["id"].(float64))), adminKey, nil, nil), 204)

	// What discovery refuses, before anything is stored.
	for why, bend := range map[string]func(on bool){
		"a document claiming another issuer": func(on bool) { r.as.WrongIssuer = on },
		"a server without PKCE":              func(on bool) { r.as.NoPKCE = on },
		"a server without registration":      func(on bool) { r.as.NoRegistration = on },
	} {
		bend(true)
		if code, out := r.start(a, adminKey, r.tid, nil); code != 502 || len(r.credentials(r.tid)) != 0 {
			t.Fatalf("%s: %d %v", why, code, out)
		}
		bend(false)
	}
	// Without registration, a client made by hand: a public one, held to PKCE.
	r.as.NoRegistration = true
	r.as.AddClient("pamvmcp-by-hand", "", loginPublicURL+"/api/oauth/callback")
	by := r.connect(r.tid, map[string]any{"client_id": "pamvmcp-by-hand", "scope": "notes.read  notes.write"}, "acct")
	if by["registered"] != false || by["client_id"] != "pamvmcp-by-hand" || r.credentials(r.tid)[0]["scope"] != "notes.read notes.write" {
		t.Fatalf("a client supplied by hand: %v, credential %v", by, r.credentials(r.tid))
	}
	reqs := r.as.Requests()
	if last := reqs[len(reqs)-1]; !last.OK || last.Auth != "none" || last.ClientID != "pamvmcp-by-hand" {
		t.Fatalf("the public client's exchange: %+v", last)
	}
	r.recordIsClean()
}

// trailless refuses the row that records a completed login.
type trailless struct{ store.Store }

func (d trailless) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == store.ActionOAuthLoginCompleted || e.Action == store.ActionOAuthLoginStarted {
		return fmt.Errorf("trail down")
	}
	return d.Store.AppendAudit(ctx, e)
}

// TestOAuthLoginFailsClosed: a login the trail cannot record is not started,
// and a connection it cannot record is not kept, here or at the server.
func TestOAuthLoginFailsClosed(t *testing.T) {
	r := newLoginRig(t, false, nil)
	a := r.mcpHarness
	opts := api.Options{Version: "test", Agents: a.verifier, Broker: newBrokerOver(t, a.st, loginPolicy), SessionKey: []byte("0123456789abcdef0123456789abcdef")}
	loginOptions(&opts)
	s, err := api.New(trailless{a.st}, a.vault, a.resolver, opts)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	down := &mcpHarness{harness: &harness{t: t, srv: hs, st: a.st}}

	if code, out := r.start(down, adminKey, r.tid, nil); code != 503 || len(r.credentials(r.tid)) != 0 {
		t.Fatalf("a start the trail cannot record: %d %v, %d credentials", code, out, len(r.credentials(r.tid)))
	}
	// Started where the trail works, completed where it does not.
	_, out := r.start(a, adminKey, r.tid, nil)
	status, page, _ := r.browse(down, r.as.Consent(t, out["authorization_url"].(string), "acct"))
	if status != 503 || !strings.Contains(page, "audit trail is unavailable") {
		t.Fatalf("a completion the trail cannot record: %d %s", status, page)
	}
	if len(r.credentials(r.tid)) != 0 || r.as.Revocations() != 1 || r.as.LiveRefresh() != 0 {
		t.Fatalf("an unrecorded connection was kept: %d credentials, %d revocations, %d live refresh tokens", len(r.credentials(r.tid)), r.as.Revocations(), r.as.LiveRefresh())
	}
}

// TestOAuthLoginOnAnHTTPTarget: the same connection in front of an API, used
// by http_call, with the same refresh when the API stops honouring a token.
func TestOAuthLoginOnAnHTTPTarget(t *testing.T) {
	r := newLoginRig(t, false, func(o *api.Options) { o.HTTP = httpexec.Config{AllowHTTP: true, Timeout: 5 * time.Second} })
	a := r.mcpHarness
	var apiURL string
	var seen []string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/.well-known/oauth-protected-resource/v1" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(r.as.ResourceMetadata(apiURL + "/v1"))
			return
		}
		if !r.as.Guard(apiURL + "/v1")(req.Header.Get("Authorization")) {
			w.WriteHeader(http.StatusUnauthorized) // no challenge: the well-known path is the only pointer
			return
		}
		seen = append(seen, r.as.Account(req.Header.Get("Authorization"))+" "+req.Method+" "+req.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[1,2,3],"you_sent":"` + req.Header.Get("Authorization") + `"}`))
	}))
	t.Cleanup(apiSrv.Close)
	apiURL = apiSrv.URL
	var tgt map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "crm", "kind": "http", "url": apiURL + "/v1", "allow": []string{"GET /items"}}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	get := map[string]any{"target": "crm", "method": "GET", "path": "/items"}

	if res := call(a, a.botKey, "http_call", get); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "no bearer, header, oauth_client or oauth_login credential") {
		t.Fatalf("before any login: %v", res)
	}
	out := r.connect(tid, nil, "acct-crm")
	if u, _ := url.Parse(out["authorization_url"].(string)); u.Query().Get("resource") != apiURL+"/v1" {
		t.Fatalf("the resource asked for: %s", out["authorization_url"])
	}
	for i := 0; i < 2; i++ {
		res := call(a, a.botKey, "http_call", get)
		if res["status"] != "executed" || res["result"].(map[string]any)["status"] != float64(200) {
			t.Fatalf("call %d: %v", i, res)
		}
		r.noSecrets("the API's echo", res["text"].(string))
		r.as.ExpireAccess() // the second call finds its token dead, and refreshes
	}
	if strings.Join(seen, "|") != "acct-crm GET /v1/items|acct-crm GET /v1/items" {
		t.Fatalf("the API saw %v", seen)
	}
	if r.trail(store.ActionUpstreamTokenRefreshed, "target:crm tool:http_call") != 1 {
		t.Fatal("http_call's refresh is not on record")
	}
	r.recordIsClean()
}

// TestPerUserLogin (with Phase 47): a target that takes each session user's
// own consent serves every call with the connection of the human it is made
// for, and with nobody else's.
func TestPerUserLogin(t *testing.T) {
	idp := signinProvider(t)
	jv, err := jwtid.New([]jwtid.Issuer{signinIssuer(t, idp, "")})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	r := newLoginRig(t, true, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
	})
	a := r.mcpHarness
	late.st = a.st
	path := fmt.Sprintf("/api/targets/%d", r.tid)
	a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": "olivia", "role": "approver"}, nil), 201)
	a.want(a.do("POST", "/api/agents", adminKey, map[string]any{"name": "copilot", "owner": "olivia", "identity": map[string]any{"issuer": idp.URL, "client": copilotClient}}, nil), 201)
	a.want(a.do("POST", path+"/grants", adminKey, map[string]any{"agent": "copilot"}, nil), 201)
	as := func(sub string) string {
		return idp.Token(t, "ES256", jwtidtest.Claims{Sub: sub, Extra: map[string]any{"client_id": copilotClient}})
	}
	alice, erin, dana := as("alice"), as("erin"), as("dana")
	own := idp.Token(t, "ES256", jwtidtest.Claims{Sub: copilotClient, Extra: map[string]any{"client_id": copilotClient}})
	query := map[string]any{"sql": "select 1"}

	// Such a target holds logins and nothing else, each one somebody's, and
	// each started by its somebody (Phase 53): an administrator starts none.
	a.want(a.do("POST", path+"/credentials", adminKey, map[string]any{"kind": "bearer", "secret": "one-for-everyone"}, nil), 400)
	if code, out := r.start(a, adminKey, r.tid, nil); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "each user's own login") {
		t.Fatalf("an administrator's start: %d %v", code, out)
	}
	keys := map[string]string{}
	for _, name := range []string{"alice", "erin"} {
		var u struct {
			Token string `json:"token"`
		}
		if name == "alice" { // the harness made her; she takes a token of her own
			a.want(a.do("POST", fmt.Sprintf("/api/users/%d/rotate", userIDOf(t, a, "alice")), adminKey, nil, &u), 200)
		} else {
			a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "auditor"}, &u), 201)
		}
		keys[name] = u.Token
		proveAt(t, a, idp, u.Token, name)
	}
	if out := r.connectMine(keys["alice"], map[string]any{"target": "notes"}, "alice-upstream"); out["for_user"] != "alice" || out["for_user_issuer"] != idp.URL {
		t.Fatalf("alice's login: %v", out)
	}
	r.connectMine(keys["erin"], map[string]any{"target": "notes"}, "erin-upstream")
	if code, _ := r.startMine(a, keys["alice"], map[string]any{"target": "notes"}); code != 409 {
		t.Fatalf("a second login for alice: %d", code)
	}
	creds := r.credentials(r.tid)
	if len(creds) != 2 || creds[0]["for_user"] != "alice" || creds[1]["for_user"] != "erin" {
		t.Fatalf("the logins: %v", creds)
	}
	// Its tools are listed through somebody's connection, named.
	a.want(a.do("POST", path+"/pin", adminKey, nil, nil), 400)
	a.want(a.do("POST", path+"/pin", adminKey, map[string]any{"user": "dana"}, nil), 502)
	a.want(a.do("POST", path+"/pin", adminKey, map[string]any{"user": "alice"}, nil), 200)

	// Each call rides the connection of the human it is made for.
	accountOf := func(bearer string) string {
		t.Helper()
		before := len(r.up.Calls())
		res := call(a, bearer, "notes__query", query)
		if res["status"] != "executed" {
			t.Fatalf("the call: %v", res)
		}
		calls := r.up.Calls()
		if len(calls) != before+1 {
			t.Fatalf("the upstream saw %d calls, not one", len(calls)-before)
		}
		return r.as.Account(calls[len(calls)-1].Auth)
	}
	if got := accountOf(alice); got != "alice-upstream" {
		t.Fatalf("alice's call used %q", got)
	}
	if got := accountOf(erin); got != "erin-upstream" {
		t.Fatalf("erin's call used %q", got)
	}
	if got := accountOf(alice); got != "alice-upstream" {
		t.Fatalf("alice's second call used %q", got)
	}
	// A child alice's session delegated to acts for alice, upstream too.
	a.want(a.do("POST", path+"/grants", adminKey, map[string]any{"agent": "bot"}, nil), 409) // bot is granted already
	del := call(a, alice, "delegate", map[string]any{"agent": "bot", "minutes": 4, "tools": []string{"notes__query"}})
	if del["status"] != "executed" {
		t.Fatalf("delegate: %v", del)
	}
	if got := accountOf(del["result"].(map[string]any)["token"].(string)); got != "alice-upstream" {
		t.Fatalf("alice's delegate used %q", got)
	}

	// Nobody's connection is a fallback: a user who has not consented is told
	// where a login is made, and a call made for no user is refused.
	calls := len(r.up.Calls())
	none := call(a, dana, "notes__query", query)
	if none["status"] != "failed" || !strings.Contains(none["reason"].(string), "no login on notes for this user") || !strings.Contains(none["reason"].(string), "/api/me/logins") {
		t.Fatalf("dana, who has not consented: %v", none)
	}
	for who, bearer := range map[string]string{"the agent with nobody behind it": own, "an agent with a key": a.botKey} {
		if res := call(a, bearer, "notes__query", query); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "made for no user") {
			t.Fatalf("%s: %v", who, res)
		}
	}
	if len(r.up.Calls()) != calls {
		t.Fatal("a refused call reached the upstream")
	}
	// A session is shown its own login and no one else's.
	shown := func(bearer string) int {
		res := call(a, bearer, "list_credentials", map[string]any{"target": "notes"})
		if res["status"] != "executed" {
			t.Fatalf("list_credentials: %v", res)
		}
		return len(res["result"].(map[string]any)["credentials"].([]any))
	}
	if shown(alice) != 1 || shown(dana) != 0 || shown(own) != 0 || shown(a.botKey) != 0 {
		t.Fatalf("logins shown: alice %d, dana %d, the agent alone %d, a key agent %d", shown(alice), shown(dana), shown(own), shown(a.botKey))
	}

	// Ending alice's ends alice's: at the server, and for her calls only.
	before := r.as.Revocations()
	a.want(a.do("DELETE", fmt.Sprintf("/api/credentials/%d", int(creds[0]["id"].(float64))), adminKey, nil, nil), 204)
	if r.as.Revocations() != before+1 || r.trail("credential.delete", `for_user:"alice" for_user_issuer:"`+idp.URL+`" revoked_at_server:true`) != 1 {
		t.Fatal("alice's login was not revoked at the server")
	}
	if res := call(a, alice, "notes__query", query); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "no login on notes for this user") {
		t.Fatalf("alice after her login was deleted: %v", res)
	}
	if got := accountOf(erin); got != "erin-upstream" {
		t.Fatalf("erin's call, after alice's login went, used %q", got)
	}
	// The record names whose login each was, and holds none of the tokens.
	if r.trail(store.ActionOAuthLoginStarted, `for_user:"alice"`) != 1 || r.trail(store.ActionOAuthLoginCompleted, `for_user:"erin"`) != 1 {
		t.Fatal("the logins are not on record by user")
	}
	r.recordIsClean()
}

// TestSweepLeavesALoginBeingCompleted (gap G57): a consent given in the last
// moment of its ten minutes is still being completed when the minute sweep
// next runs. The sweep leaves the login and its pending credential alone for
// as long as a completion can take, the callback connects it, and a login
// nobody completed is still removed afterwards.
func TestSweepLeavesALoginBeingCompleted(t *testing.T) {
	r := newLoginRig(t, false, nil)
	a := r.mcpHarness
	_, out := r.start(a, adminKey, r.tid, nil)
	u, _ := url.Parse(out["authorization_url"].(string))
	expires, err := time.Parse(time.RFC3339Nano, out["expires_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// The callback's first step, taken a second before the window closes: the
	// state is spent and the code is being exchanged.
	l, err := a.st.ConsumeOAuthLogin(t.Context(), auth.TokenHash(u.Query().Get("state")), expires.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Duration{time.Second, 30 * time.Second, time.Minute + 59*time.Second} {
		if n, err := api.SweepOAuthLogins(t.Context(), a.st, expires.Add(at)); err != nil || n != 0 {
			t.Fatalf("the sweep %v past the expiry took %d logins (%v)", at, n, err)
		}
		if c, err := a.st.GetCredential(t.Context(), l.CredentialID); err != nil || c.Connected() {
			t.Fatalf("%v past the expiry the pending credential: %+v %v", at, c, err)
		}
	}
	// The completion lands: the credential is connected, and stays.
	pending, _ := a.st.GetCredential(t.Context(), l.CredentialID)
	if err := a.st.ConnectCredential(t.Context(), pending.ID, pending.SecretEnc, pending.SecretEnc+"-connected", "notes.read", expires.Add(20*time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := api.SweepOAuthLogins(t.Context(), a.st, expires.Add(time.Hour)); err != nil || n != 0 || len(r.credentials(r.tid)) != 1 {
		t.Fatalf("the sweep took a login that was completed: %d %v", n, err)
	}
	// One nobody completes still goes, once the grace has passed too.
	var second map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "notes-2", "kind": "mcp", "url": r.up.URL}, &second), 201)
	tid2 := int(second["id"].(float64))
	if code, _ := r.start(a, adminKey, tid2, nil); code != 200 {
		t.Fatal("a second login")
	}
	if n, _ := api.SweepOAuthLogins(t.Context(), a.st, time.Now().Add(11*time.Minute)); n != 0 || len(r.credentials(tid2)) != 1 {
		t.Fatalf("an abandoned login went inside the grace: %d", n)
	}
	if n, _ := api.SweepOAuthLogins(t.Context(), a.st, time.Now().Add(12*time.Minute+time.Second)); n != 1 || len(r.credentials(tid2)) != 0 {
		t.Fatalf("an abandoned login outlived the grace: %d swept, %d credentials", n, len(r.credentials(tid2)))
	}
}
