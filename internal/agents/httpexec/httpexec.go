// Package httpexec makes one HTTP request to a registered API on an agent's
// behalf (Phase 33). The administrator registers a base URL and an allow list
// of method + path patterns; the agent names a method, a path and optionally a
// query and a body. Nothing the agent sends is ever parsed as a URL: the path
// is split, decoded and checked segment by segment, matched against the allow
// list, and re-encoded onto the base, so the request can only ever go to the
// registered scheme, host and port. The credential is a header the caller
// passes in; redirects are never followed and environment proxies are never
// used, so it cannot travel anywhere else.
package httpexec

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrShape wraps every refusal of a request's form: a method outside the
// fixed set, a path that is not a plain absolute path, a query that does not
// parse, a body where none belongs. Nothing has been sent.
var ErrShape = errors.New("http request refused")

// ErrNotAllowed is a well-formed request the target's allow list does not
// name. Nothing has been sent.
var ErrNotAllowed = errors.New("request not in the target's allow list")

// Methods is the fixed set http_call may use. CONNECT, OPTIONS and TRACE are
// not brokered: none is an API operation an agent needs.
var Methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}

func validMethod(m string) bool {
	for _, x := range Methods {
		if m == x {
			return true
		}
	}
	return false
}

// Bounds on what an administrator or an agent may hand in.
const (
	MaxAllowEntries = 64
	maxEntryLen     = 256
	MaxPathLen      = 2048
	MaxQueryLen     = 2048
)

// literalRE is a pattern segment matched exactly: RFC 3986 unreserved
// characters and the sub-delimiters that are harmless in a path, without `*`
// (a wildcard), `%` (patterns name decoded segments), `@` and `/`.
var literalRE = regexp.MustCompile(`^[A-Za-z0-9._~!$&'()+,;=:-]+$`)

// Rule is one allow-list entry: a method and a path pattern. A pattern segment
// is a literal, `*` (exactly one segment, any value) or, as the last segment
// only, `**` (zero or more further segments).
type Rule struct {
	Method string
	segs   []string
}

// String renders the rule as it was written.
func (r Rule) String() string { return r.Method + " /" + strings.Join(r.segs, "/") }

// ParseRule reads one "METHOD /path/pattern" entry.
func ParseRule(entry string) (Rule, error) {
	if len(entry) > maxEntryLen {
		return Rule{}, fmt.Errorf("allow entry longer than %d characters", maxEntryLen)
	}
	method, pattern, ok := strings.Cut(strings.TrimSpace(entry), " ")
	pattern = strings.TrimSpace(pattern)
	if !ok || !validMethod(method) {
		return Rule{}, fmt.Errorf("allow entry %q: want \"METHOD /path\" with METHOD one of %s", entry, strings.Join(Methods, ", "))
	}
	if !strings.HasPrefix(pattern, "/") {
		return Rule{}, fmt.Errorf("allow entry %q: the path must start with /", entry)
	}
	r := Rule{Method: method}
	if pattern == "/" {
		return r, nil
	}
	parts := strings.Split(strings.TrimSuffix(pattern[1:], "/"), "/")
	for i, p := range parts {
		switch {
		case p == "**" && i == len(parts)-1:
		case p == "*":
		case p == "." || p == ".." || !literalRE.MatchString(p):
			return Rule{}, fmt.Errorf("allow entry %q: segment %q is not a literal, * or a final **", entry, p)
		}
		r.segs = append(r.segs, p)
	}
	return r, nil
}

// ParseAllow reads a target's allow list. An empty list is an error: an http
// target that allows nothing is a misconfiguration, not a locked door.
func ParseAllow(entries []string) ([]Rule, error) {
	if len(entries) == 0 {
		return nil, errors.New("an http target needs at least one allow entry (\"METHOD /path/pattern\")")
	}
	if len(entries) > MaxAllowEntries {
		return nil, fmt.Errorf("at most %d allow entries", MaxAllowEntries)
	}
	out := make([]Rule, 0, len(entries))
	for _, e := range entries {
		r, err := ParseRule(e)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// match reports whether one rule names the method and the decoded segments.
func (r Rule) match(method string, segs []string) bool {
	if r.Method != method {
		return false
	}
	for i, p := range r.segs {
		if p == "**" {
			return true // the last pattern segment: anything below, or nothing
		}
		if i >= len(segs) || (p != "*" && p != segs[i]) {
			return false
		}
	}
	return len(segs) == len(r.segs)
}

// Allowed reports whether any rule names the request.
func Allowed(rules []Rule, method string, segs []string) bool {
	for _, r := range rules {
		if r.match(method, segs) {
			return true
		}
	}
	return false
}

// ValidateBase checks a registered base URL: absolute http(s) (plain http only
// when allowed), a host, and nothing that could redirect or decorate a request
// (no user info, no query, no fragment). The returned URL has no trailing slash.
func ValidateBase(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, fmt.Errorf("invalid base url %q", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return nil, errors.New("plaintext http:// base url refused (set PAM_UPSTREAM_ALLOW_HTTP to permit)")
		}
	default:
		return nil, fmt.Errorf("base url scheme %q is not http(s)", u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("base url may not carry user info, a query or a fragment")
	}
	if u.Path != "" {
		if _, _, err := SplitPath(u.EscapedPath()); err != nil {
			return nil, fmt.Errorf("base url path: %w", err)
		}
	}
	u.Path, u.RawPath = strings.TrimSuffix(u.Path, "/"), strings.TrimSuffix(u.RawPath, "/")
	return u, nil
}

// SplitPath splits an agent's absolute path into decoded segments. It refuses
// anything that is not a plain path: a missing leading slash, an empty segment
// (so `//host` and `a//b`), a `.` or `..` segment in any encoding, an encoded
// slash or backslash, a `%` left after decoding (double encoding), user-info,
// query and fragment characters, whitespace and control characters. One
// trailing slash is kept (some APIs distinguish it) and reported.
func SplitPath(p string) (segs []string, trailing bool, err error) {
	refuse := func(why string) ([]string, bool, error) {
		return nil, false, fmt.Errorf("%w: path %s", ErrShape, why)
	}
	switch {
	case len(p) > MaxPathLen:
		return refuse(fmt.Sprintf("longer than %d bytes", MaxPathLen))
	case !strings.HasPrefix(p, "/"):
		return refuse("must start with /")
	case p == "/":
		return nil, false, nil
	}
	if badRaw(p) {
		return refuse("carries a character a plain path may not (?, #, @, \\, whitespace, a control or a raw non-ASCII character)")
	}
	body := p[1:]
	if strings.HasSuffix(body, "/") {
		body, trailing = body[:len(body)-1], true
	}
	for _, raw := range strings.Split(body, "/") {
		if raw == "" {
			return refuse("has an empty segment (//)")
		}
		seg, err := url.PathUnescape(raw)
		if err != nil {
			return refuse("has a malformed percent-escape")
		}
		switch {
		case seg == "." || seg == "..":
			return refuse("has a . or .. segment")
		case badDecoded(seg):
			return refuse("has an encoded separator, a double encoding or an encoded forbidden character")
		}
		segs = append(segs, seg)
	}
	return segs, trailing, nil
}

// badRaw reports a character the path as written may not carry: it is
// printable ASCII, with anything else percent-encoded, and never the query,
// fragment or user-info delimiters or a backslash.
func badRaw(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '?' || c == '#' || c == '@' || c == '\\' {
			return true
		}
	}
	return false
}

// badDecoded reports a decoded segment that could change the request's
// meaning on a server that decodes again or splits on other separators: a
// slash or backslash, a percent sign (double encoding), `@`, a control
// character, or bytes that are not UTF-8. Spaces and other text are fine;
// they are re-encoded on the way out.
func badDecoded(seg string) bool {
	if !utf8.ValidString(seg) {
		return true
	}
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == '%' || r == '@' {
			return true
		}
	}
	return false
}

// CanonicalQuery parses an agent's query string and re-encodes it (sorted by
// key), so what is sent is what policy and the trail saw, in one canonical form.
func CanonicalQuery(q string) (string, error) {
	if q == "" {
		return "", nil
	}
	if len(q) > MaxQueryLen {
		return "", fmt.Errorf("%w: query longer than %d bytes", ErrShape, MaxQueryLen)
	}
	if strings.ContainsAny(q, "#") || strings.HasPrefix(q, "?") {
		return "", fmt.Errorf("%w: query is the part after ?, without # or the ? itself", ErrShape)
	}
	vals, err := url.ParseQuery(q)
	if err != nil {
		return "", fmt.Errorf("%w: query does not parse", ErrShape)
	}
	for k, vs := range vals {
		for _, v := range append([]string{k}, vs...) {
			if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				return "", fmt.Errorf("%w: query carries a control character", ErrShape)
			}
		}
	}
	return vals.Encode(), nil
}

// Request is what an agent asked for, before it is checked.
type Request struct {
	Method      string
	Path        string
	Query       string
	Body        string
	ContentType string
}

// Prepared is a request that passed every shape check and the allow list,
// ready to send: the URL is the base's scheme, host and port with the
// re-encoded path and the canonical query.
type Prepared struct {
	Method      string
	URL         *url.URL
	Body        string
	ContentType string
}

// canonicalPath writes decoded segments back the one way PAMvMCP sends them.
func canonicalPath(segs []string, trailing bool) string {
	if len(segs) == 0 {
		return "/"
	}
	var b strings.Builder
	for _, s := range segs {
		b.WriteString("/" + url.PathEscape(s))
	}
	if trailing {
		b.WriteString("/")
	}
	return b.String()
}

// CheckShape is every check that needs no target: the method, the path, the
// query, the content type and whether a body belongs. The broker runs it
// before policy, so no human is asked to approve a request that cannot be sent.
//
// The path and the query must arrive in their canonical form (each segment as
// url.PathEscape writes it; the query as url.Values.Encode writes it, keys
// sorted), so the string a policy rule matches is the string that is sent: a
// rule denying /v1/admin/reset cannot be stepped around as /v1/admin/res%65t.
// The refusal names the canonical form, so an agent can simply resend it.
func CheckShape(r Request) error {
	if !validMethod(r.Method) {
		return fmt.Errorf("%w: method must be one of %s", ErrShape, strings.Join(Methods, ", "))
	}
	segs, trailing, err := SplitPath(r.Path)
	if err != nil {
		return err
	}
	if canon := canonicalPath(segs, trailing); canon != r.Path {
		return fmt.Errorf("%w: path must be written in canonical form: %s", ErrShape, canon)
	}
	canonQ, err := CanonicalQuery(r.Query)
	if err != nil {
		return err
	}
	if canonQ != r.Query {
		return fmt.Errorf("%w: query must be written in canonical form (keys sorted, values encoded): %s", ErrShape, canonQ)
	}
	if r.Body != "" && (r.Method == "GET" || r.Method == "HEAD") {
		return fmt.Errorf("%w: a %s request carries no body", ErrShape, r.Method)
	}
	if r.ContentType != "" {
		if r.Body == "" {
			return fmt.Errorf("%w: content_type without a body", ErrShape)
		}
		if _, _, err := mime.ParseMediaType(r.ContentType); err != nil || strings.ContainsAny(r.ContentType, "\r\n") || len(r.ContentType) > 128 {
			return fmt.Errorf("%w: content_type is not a media type", ErrShape)
		}
	}
	return nil
}

// Prepare checks the shape, then the allow list, and builds the URL on the
// base. ErrShape and ErrNotAllowed tell the two refusals apart for the trail.
func Prepare(base *url.URL, rules []Rule, r Request) (*Prepared, error) {
	if err := CheckShape(r); err != nil {
		return nil, err
	}
	segs, trailing, _ := SplitPath(r.Path)
	if !Allowed(rules, r.Method, segs) {
		return nil, ErrNotAllowed
	}
	escaped := base.EscapedPath() + canonicalPath(segs, trailing)
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		return nil, fmt.Errorf("%w: path does not re-encode", ErrShape)
	}
	u := &url.URL{Scheme: base.Scheme, Host: base.Host, Path: decoded, RawPath: escaped, RawQuery: r.Query}
	// Belt and braces: the URL as it will be sent must name the registered
	// origin, whatever the path held.
	if back, err := url.Parse(u.String()); err != nil || back.Scheme != base.Scheme || back.Host != base.Host || back.User != nil {
		return nil, fmt.Errorf("%w: the request would leave the registered origin", ErrShape)
	}
	ct := r.ContentType
	if r.Body != "" && ct == "" {
		ct = "application/json"
	}
	return &Prepared{Method: r.Method, URL: u, Body: r.Body, ContentType: ct}, nil
}

// Config is how PAMvMCP reaches http targets. The TLS and plaintext settings
// are the upstream gateway's: every outbound leg that carries an injected
// credential follows one rule.
type Config struct {
	// Timeout bounds one request, connect to last byte (default 30s).
	Timeout time.Duration
	// MaxBytes bounds the response body kept (default 1 MiB); the rest is
	// discarded and the result says truncated.
	MaxBytes int64
	// CA, when set, replaces the system roots for verifying TLS.
	CA *x509.CertPool
	// AllowHTTP permits plaintext http:// base URLs (lab only).
	AllowHTTP bool
}

// Result is what the agent receives: the status, a few response headers, the
// body (decoded JSON when the server says JSON, else text; a body that is not
// UTF-8 is never returned, so nothing escapes the redactor as encoded bytes).
type Result struct {
	Status      int
	Headers     map[string]string
	Body        any
	Bytes       int
	Truncated   bool
	BodyOmitted string
	// Challenges are the WWW-Authenticate values of a 401 or 403 answer,
	// which PAMvMCP reads (a scope the login lacks, Phase 56) and the agent is
	// never shown.
	Challenges []string `json:"-"`
}

// keptHeaders are the response headers an agent sees. Set-Cookie, auth
// challenges and anything else stay behind.
var keptHeaders = []string{"Content-Type", "Content-Length", "Location", "ETag", "Last-Modified", "Retry-After"}

// client builds the one-request client: TLS 1.2+, the configured roots, no
// proxy from the environment, redirects never followed.
func (c Config) client() *http.Client {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // HTTP(S)_PROXY could route the credential through a third party
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.CA}
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Do sends one prepared request with header (the injected credential) and
// reads a bounded response. A non-2xx status is a result, not an error: the
// request happened and the agent must see the answer. Errors are transport
// failures; their text names the URL, never a header.
func (c Config) Do(ctx context.Context, p *Prepared, header http.Header) (Result, error) {
	if p.URL.Scheme == "http" && !c.AllowHTTP {
		return Result{}, errors.New("plaintext http:// refused (set PAM_UPSTREAM_ALLOW_HTTP to permit)")
	}
	var body io.Reader
	if p.Body != "" {
		body = strings.NewReader(p.Body)
	}
	req, err := http.NewRequestWithContext(ctx, p.Method, p.URL.String(), body)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrShape, err)
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Accept", "application/json, text/*;q=0.9, */*;q=0.5")
	req.Header.Set("User-Agent", "pamvmcp-http_call/1")
	if p.ContentType != "" {
		req.Header.Set("Content-Type", p.ContentType)
	}
	resp, err := c.client().Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return Result{}, fmt.Errorf("%s %s: %v", p.Method, p.URL.Redacted(), ue.Err)
		}
		return Result{}, err
	}
	defer resp.Body.Close()
	limit := c.MaxBytes
	if limit <= 0 {
		limit = 1 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return Result{}, fmt.Errorf("%s %s: reading the response: %v", p.Method, p.URL.Redacted(), err)
	}
	out := Result{Status: resp.StatusCode, Headers: map[string]string{}}
	if int64(len(raw)) > limit {
		raw, out.Truncated = raw[:limit], true
	}
	out.Bytes = len(raw)
	for _, h := range keptHeaders {
		if v := resp.Header.Get(h); v != "" {
			out.Headers[strings.ToLower(h)] = v
		}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		for _, v := range resp.Header.Values("WWW-Authenticate") {
			if len(out.Challenges) < 4 && len(v) <= 2048 {
				out.Challenges = append(out.Challenges, v)
			}
		}
	}
	out.Body, out.BodyOmitted = decodeBody(resp.Header.Get("Content-Type"), raw, out.Truncated)
	return out, nil
}

// decodeBody returns the body as JSON when the server says so and it parses
// whole, as text when it is UTF-8, and not at all otherwise (with the reason).
func decodeBody(contentType string, raw []byte, truncated bool) (any, string) {
	if len(raw) == 0 {
		return nil, ""
	}
	if mt, _, _ := mime.ParseMediaType(contentType); !truncated && (mt == "application/json" || strings.HasSuffix(mt, "+json")) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) == nil && !dec.More() {
			return v, ""
		}
	}
	if truncated {
		// A cut can split one multi-byte character: drop its partial tail
		// (three bytes at most; anything still invalid is binary).
		for i := 0; i < utf8.UTFMax-1 && len(raw) > 0 && !utf8.Valid(raw); i++ {
			raw = raw[:len(raw)-1]
		}
	}
	if !utf8.Valid(raw) {
		return nil, "binary"
	}
	return string(raw), ""
}
