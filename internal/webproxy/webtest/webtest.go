// Package webtest is a web admin console in process (PAMv2's Phase 30), for
// the web session tests: an https site with a form login guarded by a CSRF
// token, which accepts only the one password it was given and keeps its
// session in a cookie; and, beside the form, basic authentication. It
// records every request it is sent. A real console is CI's.
package webtest

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Console is the fake.
type Console struct {
	Srv      *httptest.Server
	User     string
	Password string
	mu       sync.Mutex
	sessions map[string]bool
	csrf     map[string]bool
	seen     []string // method path, with the Authorization and Cookie the request carried
	logins   int
}

// Start runs the console until the test ends.
func Start(t *testing.T, user, password string) *Console {
	t.Helper()
	c := &Console{User: user, Password: password, sessions: map[string]bool{}, csrf: map[string]bool{}}
	c.Srv = httptest.NewTLSServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.Srv.Close)
	return c
}

// Seen is every request the console was sent.
func (c *Console) Seen() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.seen...)
}

// Logins counts the form logins it took.
func (c *Console) Logins() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.logins
}

func random() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Console) signedIn(r *http.Request) bool {
	if u, p, ok := r.BasicAuth(); ok {
		return u == c.User && p == c.Password
	}
	ck, err := r.Cookie("console_session")
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessions[ck.Value]
}

func (c *Console) serve(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	cookies := []string{}
	for _, ck := range r.Cookies() {
		cookies = append(cookies, ck.Name)
	}
	c.seen = append(c.seen, fmt.Sprintf("%s %s auth:%t cookies:%s", r.Method, r.URL.Path, r.Header.Get("Authorization") != "", strings.Join(cookies, ",")))
	c.mu.Unlock()
	switch {
	case r.URL.Path == "/user/login" && r.Method == http.MethodGet:
		tok := random()
		c.mu.Lock()
		c.csrf[tok] = true
		c.mu.Unlock()
		fmt.Fprintf(w, `<html><body><form action="/user/login" method="post"><input type="hidden" name="_csrf" value="%s"><input name="user_name"><input type="password" name="password"><button>Sign in</button></form></body></html>`, tok)
	case r.URL.Path == "/user/login" && r.Method == http.MethodPost:
		_ = r.ParseForm()
		c.mu.Lock()
		ok := c.csrf[r.Form.Get("_csrf")] && r.Form.Get("user_name") == c.User && r.Form.Get("password") == c.Password
		delete(c.csrf, r.Form.Get("_csrf"))
		var sid string
		if ok {
			sid = random()
			c.sessions[sid] = true
			c.logins++
		}
		c.mu.Unlock()
		if !ok {
			fmt.Fprint(w, `<html><body>Wrong password<form action="/user/login" method="post"><input name="user_name"><input type="password" name="password"></form></body></html>`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "console_session", Value: sid, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, c.Srv.URL+"/", http.StatusSeeOther) // an absolute Location, as some consoles send
	case !c.signedIn(r):
		http.Redirect(w, r, "/user/login", http.StatusSeeOther)
	case r.URL.Path == "/":
		fmt.Fprintf(w, `<html><body><h1>Dashboard of %s</h1><a href="/admin/users">Users</a></body></html>`, html.EscapeString(c.User))
	case r.URL.Path == "/admin/users" && r.Method == http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		fmt.Fprintf(w, "page %s for %s", html.EscapeString(r.URL.Path), html.EscapeString(c.User))
	}
}
