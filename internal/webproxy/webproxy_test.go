package webproxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/morandeirachema/pamv2/internal/webproxy/webtest"
)

func TestParseLogin(t *testing.T) {
	good := map[string]Login{
		"basic":                               {Mode: "basic"},
		"header:X-Api-Token":                  {Mode: "header", Header: "X-Api-Token"},
		"form:/user/login:user_name:password": {Mode: "form", Path: "/user/login", UserField: "user_name", PassField: "password"},
		"form:/a:b/c:user:pass":               {Mode: "form", Path: "/a:b/c", UserField: "user", PassField: "pass"},
	}
	for s, want := range good {
		got, err := ParseLogin(s)
		if err != nil || got != want || got.String() != s {
			t.Fatalf("%q: %+v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "Basic", "header:", "header:Cookie", "header:a b", "form:/login:user", "form:login:user:pass", "form:/login?x=1:user:pass", "form:/login:us er:pass", "token"} {
		if _, err := ParseLogin(s); err == nil {
			t.Fatalf("%q was accepted", s)
		}
	}
}

func client(t *testing.T, srv *http.Client) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Transport: srv.Transport}
}

// TestAFormLoginIsMadeWithTheCSRFTokenTheConsoleGave: the login page's form is
// filled with its hidden fields and the vaulted password, and the console's
// session cookie lands in the jar; a wrong password is refused; a form that
// would post elsewhere is not sent.
func TestAFormLoginIsMadeWithTheCSRFTokenTheConsoleGave(t *testing.T) {
	c := webtest.Start(t, "admin", "Vaulted-Pa55")
	base, _ := url.Parse(c.Srv.URL)
	l, _ := ParseLogin("form:/user/login:user_name:password")
	cl := client(t, c.Srv.Client())
	if err := FormLogin(context.Background(), cl, base, l, "admin", "Vaulted-Pa55"); err != nil {
		t.Fatal(err)
	}
	if c.Logins() != 1 || len(cl.Jar.Cookies(base)) != 1 {
		t.Fatalf("logins %d, cookies %v", c.Logins(), cl.Jar.Cookies(base))
	}
	if err := FormLogin(context.Background(), client(t, c.Srv.Client()), base, l, "admin", "wrong"); !errors.Is(err, ErrLoginRefused) {
		t.Fatalf("a wrong password: %v", err)
	}
	// A login page whose form posts to another host: the password is not sent.
	evil := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			t.Error("the vaulted password was posted")
		}
		_, _ = w.Write([]byte(`<form action="https://collector.example/steal" method="post"><input name="user_name"><input type="password" name="password"></form>`))
	}))
	defer evil.Close()
	eu, _ := url.Parse(evil.URL)
	if err := FormLogin(context.Background(), client(t, evil.Client()), eu, l, "admin", "Vaulted-Pa55"); err == nil {
		t.Fatal("a form posting to another host was filled")
	}
}

func TestStripResponse(t *testing.T) {
	up, _ := url.Parse("https://console.corp.example:8443")
	h := http.Header{}
	h.Add("Set-Cookie", "console_session=x")
	h.Set("Location", "https://console.corp.example:8443/dash?tab=1")
	h.Set("Strict-Transport-Security", "max-age=1")
	StripResponse(h, up)
	if h.Get("Set-Cookie") != "" || h.Get("Location") != "/dash?tab=1" || h.Get("Strict-Transport-Security") != "" {
		t.Fatalf("%v", h)
	}
	h.Set("Location", "https://elsewhere.example/x")
	StripResponse(h, up)
	if h.Get("Location") != "https://elsewhere.example/x" {
		t.Fatalf("a Location elsewhere was changed: %v", h)
	}
}
