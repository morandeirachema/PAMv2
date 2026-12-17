// Package webproxy is what PAMv2's web sessions need beside the proxy's
// admission (PAMv2's Phase 30): how a web target's vaulted login is made, the
// form login made server-side, and the rules a proxied request and response
// are rewritten by. The listener itself is the proxy package's, so that a
// web session is admitted, recorded, watched and ended by the same code as
// every other session.
package webproxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"
)

// Login is how a web target's vaulted login is made.
type Login struct {
	// Mode is "basic" (an Authorization header on every request), "header"
	// (the secret as one header's value on every request) or "form" (a form
	// login made once, at the session's start, whose cookies the session
	// keeps on PAMv2's side).
	Mode string
	// Header is the header's name, for "header".
	Header string
	// Path, UserField and PassField are the login page and its two fields,
	// for "form".
	Path, UserField, PassField string
}

var (
	headerName = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	fieldName  = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]]{1,64}$`)
)

// ParseLogin reads a target's web_login: "basic", "header:<name>" or
// "form:<path>:<user field>:<password field>".
func ParseLogin(s string) (Login, error) {
	switch {
	case s == "basic":
		return Login{Mode: "basic"}, nil
	case strings.HasPrefix(s, "header:"):
		name := strings.TrimPrefix(s, "header:")
		if !headerName.MatchString(name) || strings.EqualFold(name, "Cookie") || strings.EqualFold(name, "Host") {
			return Login{}, errors.New(`web_login header: a header name (letters, digits, "-"), not Cookie or Host`)
		}
		return Login{Mode: "header", Header: http.CanonicalHeaderKey(name)}, nil
	case strings.HasPrefix(s, "form:"):
		rest := strings.TrimPrefix(s, "form:")
		i := strings.LastIndex(rest, ":")
		if i < 0 {
			break
		}
		pass := rest[i+1:]
		rest = rest[:i]
		j := strings.LastIndex(rest, ":")
		if j < 0 {
			break
		}
		path, user := rest[:j], rest[j+1:]
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?# ") || len(path) > 512 || !fieldName.MatchString(user) || !fieldName.MatchString(pass) {
			break
		}
		return Login{Mode: "form", Path: path, UserField: user, PassField: pass}, nil
	}
	return Login{}, errors.New(`web_login must be "basic", "header:<name>" or "form:<path>:<user field>:<password field>"`)
}

// String is the login's stored form.
func (l Login) String() string {
	switch l.Mode {
	case "header":
		return "header:" + l.Header
	case "form":
		return "form:" + l.Path + ":" + l.UserField + ":" + l.PassField
	}
	return l.Mode
}

// Inject sets on r what the login puts on every request: an Authorization
// header for basic, the named header for header; nothing for form, whose
// session is its cookies.
func (l Login) Inject(r *http.Request, user, secret string) {
	switch l.Mode {
	case "basic":
		r.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+secret)))
	case "header":
		r.Header.Set(l.Header, secret)
	}
}

// maxLoginPage bounds what a login page is read up to.
const maxLoginPage = 2 << 20

// ErrLoginRefused is a form login the console did not take.
var ErrLoginRefused = errors.New("the console did not take the vaulted login")

// FormLogin makes l's form login against base with client, whose cookie jar
// keeps the session it opens: the login page is read, the form that holds
// the password field is filled (its hidden fields, a CSRF token among them,
// as the page gave them) and sent. The login is taken when the page the
// console answers with holds no password field: a console that refuses a
// login shows the form again.
func FormLogin(ctx context.Context, client *http.Client, base *url.URL, l Login, user, secret string) error {
	if l.Mode != "form" {
		return nil
	}
	page := base.ResolveReference(&url.URL{Path: l.Path})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, page.String(), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxLoginPage))
	resp.Body.Close()
	if err != nil {
		return err
	}
	at := resp.Request.URL
	form, ok := findForm(body, l.PassField)
	if !ok {
		return fmt.Errorf("the login page %s holds no form with a %q field", at.Path, l.PassField)
	}
	action := at
	if form.action != "" {
		u, err := at.Parse(form.action)
		if err != nil {
			return fmt.Errorf("the login form's action does not parse")
		}
		action = u
	}
	if action.Host != base.Host || action.Scheme != base.Scheme {
		// The vaulted password goes to the target, or nowhere.
		return fmt.Errorf("the login form posts to %s, not to the target", action.Host)
	}
	values := url.Values{}
	for name, v := range form.hidden {
		values.Set(name, v)
	}
	values.Set(l.UserField, user)
	values.Set(l.PassField, secret)
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, action.String(), strings.NewReader(values.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", base.Scheme+"://"+base.Host)
	req.Header.Set("Referer", at.String())
	resp, err = client.Do(req)
	if err != nil {
		return err
	}
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxLoginPage))
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return ErrLoginRefused
	}
	if _, again := findForm(answer, l.PassField); again {
		return ErrLoginRefused
	}
	return nil
}

type loginForm struct {
	action string
	hidden map[string]string
}

// findForm is the first form in page that holds an input named field, with
// its action and its hidden inputs.
func findForm(page []byte, field string) (loginForm, bool) {
	doc, err := html.Parse(bytes.NewReader(page))
	if err != nil {
		return loginForm{}, false
	}
	var found *loginForm
	var walk func(n *html.Node, form *loginForm, holds *bool)
	walk = func(n *html.Node, form *loginForm, holds *bool) {
		if found != nil {
			return
		}
		if n.Type == html.ElementNode && n.Data == "form" {
			f := &loginForm{action: attr(n, "action"), hidden: map[string]string{}}
			h := false
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c, f, &h)
			}
			if h && found == nil {
				found = f
			}
			return
		}
		if n.Type == html.ElementNode && n.Data == "input" && form != nil {
			name := attr(n, "name")
			switch {
			case name == field:
				*holds = true
			case strings.EqualFold(attr(n, "type"), "hidden") && name != "":
				form.hidden[name] = attr(n, "value")
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, form, holds)
		}
	}
	h := false
	walk(doc, nil, &h)
	if found == nil {
		return loginForm{}, false
	}
	return *found, true
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

// RequestLine is a request as the rules and the record read it: its method
// and its path, with the query, bounded.
func RequestLine(r *http.Request) string {
	p := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		p += "?" + r.URL.RawQuery
	}
	if len(p) > 1024 {
		p = p[:1024]
	}
	return r.Method + " " + p
}

// StripResponse takes from a console's response what must not reach the
// browser: its cookies, which stay on PAMv2's side, and a Location that names
// the console itself, made relative so the browser stays on the proxy.
func StripResponse(h http.Header, upstream *url.URL) {
	h.Del("Set-Cookie")
	if loc := h.Get("Location"); loc != "" {
		if u, err := url.Parse(loc); err == nil && u.IsAbs() && strings.EqualFold(u.Host, upstream.Host) {
			rel := u.EscapedPath()
			if rel == "" {
				rel = "/"
			}
			if u.RawQuery != "" {
				rel += "?" + u.RawQuery
			}
			h.Set("Location", rel)
		}
	}
	// The console's own policy on the proxy's origin would be the
	// console's; the proxy's is its own.
	h.Del("Strict-Transport-Security")
	h.Del("Alt-Svc")
}
