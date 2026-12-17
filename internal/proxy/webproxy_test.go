package proxy_test

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/webproxy/webtest"
)

// webFixture is a web listener in front of an in-process console.
type webFixture struct {
	t       *testing.T
	st      store.Store
	console *webtest.Console
	target  *store.Target
	base    string
	reg     *session.Registry
	browser *http.Client
}

func newWebFixture(t *testing.T, login string, cfg proxy.WebConfig) *webFixture {
	t.Helper()
	st, v := memstore.New(), mustVault(t)
	console := webtest.Start(t, "admin", upstreamSecret)
	u, _ := url.Parse(console.Srv.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	p := 0
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	ctx := context.Background()
	tg := &store.Target{Name: "console-01", Host: host, Port: p, OSType: "linux", Protocol: "web", WebLogin: login}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	cr := &store.Credential{TargetID: tg.ID, Username: "admin", SecretType: "password"}
	if err := st.CreateCredential(ctx, cr); err != nil {
		t.Fatal(err)
	}
	enc, _ := v.Encrypt(ctx, upstreamSecret, store.CredentialAAD(tg.ID, cr.ID))
	if err := st.UpdateCredentialSecretEnc(ctx, cr.ID, enc); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(ctx, &store.User{Username: "dana", Role: "user", TokenHash: auth.TokenHash("dana-key")}); err != nil {
		t.Fatal(err)
	}
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	reg := session.NewRegistry()
	cfg.Sessions, cfg.RecordingDir, cfg.DialTimeout = reg, t.TempDir(), 5*time.Second
	cfg.ClientTLS = &tls.Config{Certificates: []tls.Certificate{mysqltest.SelfSigned(t)}, MinVersion: tls.VersionTLS12}
	wx, err := proxy.NewWeb(st, v, resolver, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = wx.Serve(sctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec G402 -- the test's own listener
	return &webFixture{t: t, st: st, console: console, target: tg, base: "https://" + ln.Addr().String(), reg: reg, browser: browser}
}

// token mints a web token for target as /api/web-token would.
func (f *webFixture) token(targetID int64, name string) string {
	f.t.Helper()
	tok := "web-token-" + name
	if err := f.st.CreateSession(context.Background(), &store.Session{Username: "dana", Role: "user", Scope: auth.SessionScopeWeb,
		TokenHash: auth.TokenHash(tok), ExpiresAt: time.Now().Add(time.Minute), TargetID: &targetID}); err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func (f *webFixture) get(path string) (int, string) {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.base+path, nil)
	req.Header.Set("Sec-Fetch-Dest", "document")
	resp, err := f.browser.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b := new(strings.Builder)
	_, _ = io_copy(b, resp)
	return resp.StatusCode, b.String()
}

func io_copy(b *strings.Builder, resp *http.Response) (int64, error) {
	buf := make([]byte, 32<<10)
	var n int64
	for {
		k, err := resp.Body.Read(buf)
		b.Write(buf[:k])
		n += int64(k)
		if err != nil {
			return n, nil
		}
	}
}

func webAudit(t *testing.T, st store.Store, action string, needles ...string) bool {
	t.Helper()
	evs, _ := st.ListAudit(context.Background(), 500)
	for _, e := range evs {
		if e.Action != action {
			continue
		}
		all := true
		for _, n := range needles {
			all = all && strings.Contains(e.Detail, n)
		}
		if all {
			return true
		}
	}
	return false
}

// TestAWebSessionWithTheVaultedLogin is Phase 30's central claim: a person
// follows a web token's link, PAMv2 makes the console's form login (CSRF
// token included) with the vaulted password, and the person's browser sees
// the console signed in while holding none of its cookies and never the
// password; each page is on record before it is passed on; the token is
// spent; a request the rules refuse never reaches the console; a supervisor
// ends the session.
func TestAWebSessionWithTheVaultedLogin(t *testing.T) {
	guard, err := cmdguard.New([]string{`(?i)^DELETE /admin/`})
	if err != nil {
		t.Fatal(err)
	}
	f := newWebFixture(t, "form:/user/login:user_name:password", proxy.WebConfig{CommandGuard: guard})
	tok := f.token(f.target.ID, "a")
	code, body := f.get("/_pam/open?t=" + tok)
	if code != http.StatusOK || !strings.Contains(body, "Dashboard of admin") {
		t.Fatalf("opening the session: %d %q", code, body)
	}
	if f.console.Logins() != 1 {
		t.Fatalf("the console took %d logins", f.console.Logins())
	}
	pu, _ := url.Parse(f.base)
	for _, ck := range f.browser.Jar.Cookies(pu) {
		if ck.Name != "pam_web" {
			t.Fatalf("the browser holds the console's cookie %s", ck.Name)
		}
	}
	if code, body := f.get("/admin/users"); code != http.StatusOK || !strings.Contains(body, "page /admin/users for admin") {
		t.Fatalf("a page of the console: %d %q", code, body)
	}
	// The token is spent.
	other, _ := cookiejar.New(nil)
	f2 := *f
	f2.browser = &http.Client{Jar: other, Transport: f.browser.Transport}
	if code, _ := f2.get("/_pam/open?t=" + tok); code != http.StatusUnauthorized {
		t.Fatalf("a spent token opened a session: %d", code)
	}
	// A refused request never reaches the console.
	req, _ := http.NewRequest(http.MethodDelete, f.base+"/admin/users", nil)
	resp, err := f.browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a refused request: %d", resp.StatusCode)
	}
	for _, s := range f.console.Seen() {
		if strings.HasPrefix(s, "DELETE") {
			t.Fatalf("the refused request reached the console: %q", s)
		}
	}
	for _, want := range [][]string{
		{"web.session.start", "target:console-01", "cred_user:admin", "via:web"},
		{"web.request", "GET /admin/users"},
		{"command.blocked", "via:web", "DELETE /admin/users"},
	} {
		if !webAudit(t, f.st, want[0], want[1:]...) {
			t.Fatalf("no %s row with %q", want[0], want[1:])
		}
	}
	// A supervisor ends it: the next request is refused, and the end is on record.
	list := f.reg.List()
	if len(list) != 1 || list[0].Protocol != "web" || list[0].Actor != "dana" {
		t.Fatalf("the live registry: %+v", list)
	}
	f.reg.Kill(list[0].ID)
	if code, _ := f.get("/"); code != http.StatusUnauthorized && code != http.StatusGone {
		t.Fatalf("after a kill: %d", code)
	}
	if !webAudit(t, f.st, "web.session.end", "reason:ended-by-a-supervisor") || !webAudit(t, f.st, "session.record", "proto:web") {
		t.Fatal("the end is not on record")
	}
	for _, s := range f.console.Seen() {
		if strings.Contains(s, "pam_web") {
			t.Fatalf("PAMv2's cookie reached the console: %q", s)
		}
	}
}

// TestBasicAndTheDoorsWebTokensKeep: a basic login is added to every request
// and never sent by the browser; a full session's key is no web token; and
// the listener serves nothing without a session. (A web token opens the one
// target it was minted for: the target is read from the token itself.)
func TestBasicAndTheDoorsWebTokensKeep(t *testing.T) {
	f := newWebFixture(t, "basic", proxy.WebConfig{})
	if code, body := f.get("/_pam/open?t=" + f.token(f.target.ID, "b")); code != http.StatusOK || !strings.Contains(body, "Dashboard of admin") {
		t.Fatalf("a basic login: %d %q", code, body)
	}
	if f.console.Logins() != 0 {
		t.Fatal("a basic target made a form login")
	}
	jar, _ := cookiejar.New(nil)
	g := *f
	g.browser = &http.Client{Jar: jar, Transport: f.browser.Transport}
	if code, _ := g.get("/_pam/open?t=dana-key"); code != http.StatusForbidden {
		t.Fatalf("a full session's key as a web token: %d", code)
	}
	// The listener's own pages carry no session.
	if code, _ := g.get("/"); code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", code)
	}
	if !webAudit(t, f.st, "authz.denied", "reason:not-a-web-token") {
		t.Fatal("the wrong kind of token is not on record")
	}
}
