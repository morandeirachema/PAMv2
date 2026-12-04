package api_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// TestALoginOnlyItsHumanCompletes (Phase 53): a consent completes only in the
// browser that started the login, for the shared login and a per-user one,
// so a consent URL handed to anyone else connects nothing. A per-user login
// is its human's own act, for the account they proved: an administrator
// starts none for them, another human cannot start one for their account or
// end it, and it is not completed if the proof lapsed meanwhile. The human
// ends their own, at the server first.
func TestALoginOnlyItsHumanCompletes(t *testing.T) {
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
	keys := map[string]string{}
	for _, name := range []string{"dana", "erin"} {
		var u struct {
			Token string `json:"token"`
		}
		a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "auditor"}, &u), 201)
		keys[name] = u.Token
	}
	proveAt(t, a, idp, keys["dana"], "00u-dana")
	proveAt(t, a, idp, keys["erin"], "00u-erin")
	danaSession := idp.Token(t, "ES256", jwtidtest.Claims{Sub: "00u-dana", Extra: map[string]any{"client_id": copilotClient}})
	query := map[string]any{"sql": "select 1"}

	// The shared login of another target: the administrator's consent URL,
	// carried to anyone else's browser, connects nothing.
	var shared map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "wiki", "kind": "mcp", "url": r.up.URL}, &shared), 201)
	wiki := int(shared["id"].(float64))
	code, out := r.start(a, adminKey, wiki, nil)
	if code != 200 {
		t.Fatalf("the shared start: %d %v", code, out)
	}
	authURL := out["authorization_url"].(string)
	state, _ := url.Parse(authURL)
	cookie := r.cookies[state.Query().Get("state")]
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/api/oauth/callback" || cookie.MaxAge != 600 {
		t.Fatalf("the login's cookie: %+v", cookie)
	}
	_, other := r.startMine(a, keys["erin"], map[string]any{"target": "notes"})
	otherState, _ := url.Parse(other["authorization_url"].(string))
	for i, browser := range []*http.Cookie{nil, r.cookies[otherState.Query().Get("state")]} {
		if i > 0 {
			_, out = r.start(a, adminKey, wiki, nil)
			authURL = out["authorization_url"].(string)
		}
		back := r.as.Consent(t, authURL, "someone-elses-account")
		status, page, _ := r.browseWith(a, back, browser)
		if status != 403 || !strings.Contains(page, "started in another browser") {
			t.Fatalf("the shared consent in browser %d: %d %s", i, status, page)
		}
		if creds := r.credentials(wiki); len(creds) != 0 {
			t.Fatalf("a consent in another browser left %v", creds)
		}
		// Spent: the browser that started it cannot complete it now either.
		if status, _, _ := r.browse(a, back); status != 404 {
			t.Fatalf("the spent shared login: %d", status)
		}
	}
	if n := r.trail(store.ActionOAuthLoginFailed, `stage:browser`); n != 2 {
		t.Fatalf("%d refusals of another browser on record", n)
	}
	r.connect(wiki, nil, "the-teams-account")
	if creds := r.credentials(wiki); len(creds) != 1 || creds[0]["connected_at"] == nil {
		t.Fatalf("the shared login in the administrator's own browser: %v", creds)
	}

	// A per-user login is the human's: an administrator starts none for
	// them, and the fields that said whose it was are retired.
	if code, out := r.start(a, adminKey, r.tid, nil); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "/api/me/logins") {
		t.Fatalf("an administrator's start for someone: %d %v", code, out)
	}
	if code, out := r.start(a, adminKey, wiki, map[string]any{"user": "00u-dana"}); code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "retired") {
		t.Fatalf("a start naming a user: %d %v", code, out)
	}
	// An administrator's statement is not a proof: a login is not started
	// for an account dana was only stated to be.
	a.want(a.do("POST", fmt.Sprintf("/api/users/%d/subjects", userIDOf(t, a, "dana")), adminKey, map[string]any{"issuer": idp.URL, "subject": "00u-dana-stated"}, nil), 201)
	if code, out := r.startMine(a, keys["dana"], map[string]any{"target": "notes", "subject": "00u-dana-stated"}); code != 409 {
		t.Fatalf("dana for an account she was only stated to be: %d %v", code, out)
	}
	// erin cannot start one for dana's account, nor can nobody.
	if code, out := r.startMine(a, keys["erin"], map[string]any{"target": "notes", "subject": "00u-dana"}); code != 409 {
		t.Fatalf("erin for dana's account: %d %v", code, out)
	}
	if code, _ := r.startMine(a, adminKey, map[string]any{"target": "notes"}); code != 403 {
		t.Fatalf("the bootstrap key: %d", code)
	}
	if code, out := r.startMine(a, keys["dana"], map[string]any{"target": "wiki"}); code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "one login for every agent") {
		t.Fatalf("dana on a shared target: %d %v", code, out)
	}

	// dana's consent URL completed in erin's browser connects nothing.
	_, out = r.startMine(a, keys["dana"], map[string]any{"target": "notes"})
	_, erins := r.startMine(a, keys["erin"], map[string]any{"target": "notes"})
	erinsState, _ := url.Parse(erins["authorization_url"].(string))
	status, page, _ := r.browseWith(a, r.as.Consent(t, out["authorization_url"].(string), "erins-account"), r.cookies[erinsState.Query().Get("state")])
	if status != 403 || !strings.Contains(page, "started in another browser") {
		t.Fatalf("dana's consent in erin's browser: %d %s", status, page)
	}
	for _, c := range r.credentials(r.tid) {
		if c["for_user"] == "00u-dana" {
			t.Fatalf("dana has a login she did not make: %v", c)
		}
	}
	// In her own browser: connected, for the account she proved, and her
	// agent's calls ride it.
	if out := r.connectMine(keys["dana"], map[string]any{"target": "notes"}, "danas-account"); out["for_user"] != "00u-dana" || out["for_user_issuer"] != idp.URL {
		t.Fatalf("dana's login: %v", out)
	}
	a.want(a.do("POST", path+"/pin", adminKey, map[string]any{"user": "00u-dana"}, nil), 200)
	before := len(r.up.Calls())
	if res := call(a, danaSession, "notes__query", query); res["status"] != "executed" || len(r.up.Calls()) != before+1 || r.as.Account(r.up.Calls()[before].Auth) != "danas-account" {
		t.Fatalf("dana's agent's call: %v", res)
	}
	if n := r.trail(store.ActionOAuthLoginStarted, `for_user:"00u-dana"`); n < 1 {
		t.Fatal("dana's start is not on record")
	}
	var me map[string]any
	a.want(a.do("GET", "/api/me", keys["dana"], nil, &me), 200)
	logins, _ := me["logins"].([]any)
	if len(logins) != 1 || logins[0].(map[string]any)["target"] != "notes" || logins[0].(map[string]any)["connected"] != true {
		t.Fatalf("dana's own logins: %v", me["logins"])
	}
	danasLogin := int(logins[0].(map[string]any)["id"].(float64))

	// Only dana ends it: erin and nobody are told there is no such login.
	for _, key := range []string{keys["erin"], adminKey} {
		a.want(a.do("DELETE", fmt.Sprintf("/api/me/logins/%d", danasLogin), key, nil, nil), 404)
	}
	// Nor erin once an administrator states that dana's account is hers: a
	// statement is not a proof, and a login is its prover's.
	bindingOf := func(sub string) int {
		all, err := a.st.ListUserSubjects(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range all {
			if b.Subject == sub {
				return int(b.ID)
			}
		}
		t.Fatalf("no binding of %s", sub)
		return 0
	}
	a.want(a.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", userIDOf(t, a, "dana"), bindingOf("00u-dana")), adminKey, nil, nil), 200)
	a.want(a.do("POST", fmt.Sprintf("/api/users/%d/subjects", userIDOf(t, a, "erin")), adminKey, map[string]any{"issuer": idp.URL, "subject": "00u-dana"}, nil), 201)
	a.want(a.do("DELETE", fmt.Sprintf("/api/me/logins/%d", danasLogin), keys["erin"], nil, nil), 404)
	a.want(a.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", userIDOf(t, a, "erin"), bindingOf("00u-dana")), adminKey, nil, nil), 200)
	proveAt(t, a, idp, keys["dana"], "00u-dana")
	revoked := r.as.Revocations()
	a.want(a.do("DELETE", fmt.Sprintf("/api/me/logins/%d", danasLogin), keys["dana"], nil, nil), 204)
	if r.as.Revocations() != revoked+1 || r.trail("credential.delete", `for_user:"00u-dana" for_user_issuer:"`+idp.URL+`" revoked_at_server:true via:me`) != 1 {
		t.Fatal("dana's login was not ended at the server, on record")
	}
	if res := call(a, danaSession, "notes__query", query); res["status"] != "failed" || !strings.Contains(fmt.Sprint(res["reason"]), "/api/me/logins") {
		t.Fatalf("dana's agent after she ended her login: %v", res)
	}

	// A proof that lapses while the consent is given connects nothing.
	_, out = r.startMine(a, keys["dana"], map[string]any{"target": "notes"})
	a.want(a.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", userIDOf(t, a, "dana"), bindingOf("00u-dana")), adminKey, nil, nil), 200)
	status, page, _ = r.browse(a, r.as.Consent(t, out["authorization_url"].(string), "danas-account"))
	if status != 409 || !strings.Contains(page, "no longer proven") {
		t.Fatalf("a consent after the proof lapsed: %d %s", status, page)
	}
	if n := r.trail(store.ActionOAuthLoginFailed, `stage:proof`); n != 1 {
		t.Fatalf("%d lapsed proofs on record", n)
	}
	for _, c := range r.credentials(r.tid) {
		if c["for_user"] == "00u-dana" {
			t.Fatalf("a login for a lapsed proof: %v", c)
		}
	}
	r.recordIsClean()
}

// jarBrowser is a browser as far as cookies go: a real cookie jar for the
// public address, which keeps one cookie per name and path as a browser does.
type jarBrowser struct {
	t   *testing.T
	jar *cookiejar.Jar
}

func newJarBrowser(t *testing.T) *jarBrowser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &jarBrowser{t: t, jar: jar}
}

// took keeps the cookies a response to a request at publicPath set.
func (b *jarBrowser) took(publicPath string, resp *http.Response) {
	u, _ := url.Parse(loginPublicURL + publicPath)
	b.jar.SetCookies(u, resp.Cookies())
}

// follow is the browser following the provider's redirect to public, on the
// test server, with the cookies it holds for that address.
func (b *jarBrowser) follow(srv, public string) (int, string) {
	b.t.Helper()
	u, _ := url.Parse(public)
	req, _ := http.NewRequest("GET", srv+strings.TrimPrefix(public, loginPublicURL), nil)
	for _, c := range b.jar.Cookies(u) {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(resp.Body)
	b.jar.SetCookies(u, resp.Cookies())
	return resp.StatusCode, string(page)
}

// TestTwoStartsInOneBrowser (gap G64): logins and sign-ins started one after
// the other in the same browser each complete, whichever order their
// consents come back in: a start's cookie is its own, not the browser's one.
func TestTwoStartsInOneBrowser(t *testing.T) {
	r := newLoginRig(t, false, nil)
	a := r.mcpHarness
	var second map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "wiki", "kind": "mcp", "url": r.up.URL}, &second), 201)
	wiki := int(second["id"].(float64))
	b := newJarBrowser(t)
	start := func(tid int) string {
		var out map[string]any
		resp := a.do("POST", fmt.Sprintf("/api/targets/%d/oauth/start", tid), adminKey, nil, &out)
		if resp.StatusCode != 200 {
			t.Fatalf("start: %d %v", resp.StatusCode, out)
		}
		b.took(fmt.Sprintf("/api/targets/%d/oauth/start", tid), resp)
		return out["authorization_url"].(string)
	}
	first, other := start(r.tid), start(wiki)
	for name, authURL := range map[string]string{"the first": first, "the second": other} {
		if status, page := b.follow(a.srv.URL, r.as.Consent(t, authURL, "acct-"+name)); status != 200 || !strings.Contains(page, "Connected: ") {
			t.Fatalf("%s login's consent in the browser that started both: %d %s", name, status, page)
		}
	}
	if len(r.credentials(r.tid)) != 1 || len(r.credentials(wiki)) != 1 {
		t.Fatal("both logins did not connect")
	}

	// Two sign-ins in one browser, completed in the order they were started.
	s := newSigninRig(t, "", nil)
	sb := newJarBrowser(t)
	prove := func() string {
		var out map[string]any
		resp := s.do("POST", "/api/me/subjects/prove", s.keys["dana"], nil, &out)
		sb.took("/api/me/subjects/prove", resp)
		return out["authorization_url"].(string)
	}
	one, two := prove(), prove()
	for sub, authURL := range map[string]string{"00u-dana": one, "00u-dana-second-account": two} {
		if status, page := sb.follow(s.srv.URL, s.idp.SignIn(t, authURL, sub)); status != 200 || !strings.Contains(page, "Proven: dana is "+sub) {
			t.Fatalf("the sign-in as %s: %d %s", sub, status, page)
		}
	}
}

// TestBehindAPathPrefix (gap G65): with PAMvMCP served under a path
// (PAM_PUBLIC_URL=https://pam.example.test/pam, a proxy that strips /pam),
// a login and a sign-in complete: their cookies are scoped to the callback
// as the browser reaches it, and the sign-in page leads back to the console
// relatively.
func TestBehindAPathPrefix(t *testing.T) {
	const public = "https://pam.example.test/pam"
	jar, _ := cookiejar.New(nil)
	took := func(path string, resp *http.Response) {
		u, _ := url.Parse(public + path)
		jar.SetCookies(u, resp.Cookies())
	}
	// follow goes through the proxy: the prefix is stripped on the way in.
	follow := func(srv, redirect string) (int, string) {
		t.Helper()
		if !strings.HasPrefix(redirect, public+"/api/") {
			t.Fatalf("the browser was sent to %s", redirect)
		}
		u, _ := url.Parse(redirect)
		req, _ := http.NewRequest("GET", srv+strings.TrimPrefix(redirect, public), nil)
		for _, c := range jar.Cookies(u) {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		page, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(page)
	}

	r := newLoginRig(t, false, func(o *api.Options) { o.PublicURL = public })
	var out map[string]any
	resp := r.do("POST", fmt.Sprintf("/api/targets/%d/oauth/start", r.tid), adminKey, nil, &out)
	took(fmt.Sprintf("/api/targets/%d/oauth/start", r.tid), resp)
	if c := resp.Cookies(); len(c) != 1 || c[0].Path != "/pam/api/oauth/callback" || out["redirect_uri"] != public+"/api/oauth/callback" {
		t.Fatalf("the login's cookie %+v and redirect %v", c, out["redirect_uri"])
	}
	if status, page := follow(r.srv.URL, r.as.Consent(t, out["authorization_url"].(string), "acct")); status != 200 || !strings.Contains(page, "Connected: notes") {
		t.Fatalf("a login behind the prefix: %d %s", status, page)
	}

	s := newSigninRig(t, "", func(o *api.Options) { o.PublicURL = public })
	s.idp.OpenID(signinClient, signinSecret, public+"/api/signin/callback")
	resp = s.do("POST", "/api/me/subjects/prove", s.keys["dana"], nil, &out)
	took("/api/me/subjects/prove", resp)
	status, page := follow(s.srv.URL, s.idp.SignIn(t, out["authorization_url"].(string), "00u-dana"))
	if status != 200 || !strings.Contains(page, "Proven: dana is 00u-dana") || !strings.Contains(page, `href="../../"`) {
		t.Fatalf("a sign-in behind the prefix: %d %s", status, page)
	}
}

// TestARestartRegistersNothing (gap G68): a human who starts their own login
// again and again registers PAMvMCP at the upstream's server once, the
// first time; each start after keeps that client. A client they name is
// theirs to use, and another person's start registers their own once.
func TestARestartRegistersNothing(t *testing.T) {
	idp := signinProvider(t)
	jv, err := jwtid.New([]jwtid.Issuer{signinIssuer(t, idp, "")})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	r := newLoginRig(t, true, func(o *api.Options) { o.Issuers = get })
	a := r.mcpHarness
	keys := map[string]string{}
	for _, name := range []string{"dana", "erin"} {
		var u struct {
			Token string `json:"token"`
		}
		a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "auditor"}, &u), 201)
		keys[name] = u.Token
		proveAt(t, a, idp, u.Token, "00u-"+name)
	}
	before := r.as.Registrations()
	var clients []string
	for range 5 {
		code, out := r.startMine(a, keys["dana"], map[string]any{"target": "notes"})
		if code != 200 {
			t.Fatalf("start: %d %v", code, out)
		}
		clients = append(clients, fmt.Sprint(out["client_id"]))
	}
	if n := r.as.Registrations() - before; n != 1 || clients[0] != clients[4] {
		t.Fatalf("five starts by dana registered %d clients: %v", n, clients)
	}
	// The kept client still connects.
	code, out := r.startMine(a, keys["dana"], map[string]any{"target": "notes"})
	if code != 200 {
		t.Fatalf("start: %d %v", code, out)
	}
	if status, page, _ := r.browse(a, r.as.Consent(t, out["authorization_url"].(string), "danas-account")); status != 200 || !strings.Contains(page, "Connected: ") {
		t.Fatalf("the consent with the kept client: %d %s", status, page)
	}
	// A client she names is the one used; erin's first start registers once.
	if code, out := r.startMine(a, keys["erin"], map[string]any{"target": "notes", "client_id": "erins-by-hand"}); code != 200 || out["client_id"] != "erins-by-hand" {
		t.Fatalf("erin's named client: %d %v", code, out)
	}
	if code, out := r.startMine(a, keys["erin"], map[string]any{"target": "notes"}); code != 200 || out["client_id"] != "erins-by-hand" || r.as.Registrations()-before != 1 {
		t.Fatalf("erin's restart: %d %v", code, out)
	}
}
