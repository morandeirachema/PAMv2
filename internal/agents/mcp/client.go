package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrUnauthorized is returned when the upstream answers HTTP 401: the injected
// credential was refused. The gateway uses it to forget a minted token and try
// once more with a fresh one (Phase 27).
var ErrUnauthorized = errors.New("mcp: upstream returned HTTP 401")

// ClientConfig is how PAMvMCP reaches upstream MCP servers.
type ClientConfig struct {
	// Timeout bounds one request (default 30s).
	Timeout time.Duration
	// CA, when set, replaces the system roots for verifying upstream TLS.
	CA *x509.CertPool
	// AllowHTTP permits plaintext http:// upstreams. Off by default: the
	// credential PAMvMCP injects would travel in the clear.
	AllowHTTP bool
	// Eras, shared by every client built from the config, remembers which
	// era each upstream speaks (Phase 55). nil finds out every time.
	Eras *Eras
}

// ToolInfo is one upstream tool as advertised by tools/list. InputSchema is kept
// raw: it is hashed for pinning and used verbatim for argument validation.
type ToolInfo struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}

// CallResult is an upstream tools/call result.
type CallResult struct {
	Content           []map[string]any `json:"content"`
	StructuredContent any              `json:"structuredContent,omitempty"`
	IsError           bool             `json:"isError,omitempty"`
}

// Client is an MCP client over Streamable HTTP, bound to one upstream and one
// set of injected headers. It speaks JSON responses and the SSE response form,
// in either era (Phase 55): the stateless revision, or initialize and a
// session.
type Client struct {
	url      string
	endpoint string // the URL without its query: what the era is remembered by
	header   http.Header
	http     *http.Client
	eras     *Eras
	session  atomic.Value // string: the legacy session, when the upstream gave one
	nextID   atomic.Int64
	// version is the revision spoken: Modern, or the legacy one initialize
	// negotiated.
	version string
	// assumed is set while the modern revision is spoken because the upstream
	// was remembered as modern and no answer has confirmed it yet.
	assumed bool
	// schemas are the input schemas of the last ListTools, which a modern
	// tools/call mirrors arguments from into Mcp-Param headers.
	mu      sync.Mutex
	schemas map[string]json.RawMessage
}

// Eras remembers which era each upstream speaks (Phase 55), so the gateway
// finds out once per upstream and not on every call. An upstream is its
// endpoint, the URL without its query: two servers behind one origin, at two
// paths, may be of two eras. A nil *Eras remembers nothing. Safe for
// concurrent use.
type Eras struct {
	mu     sync.Mutex
	modern map[string]bool
}

// NewEras returns an empty memory.
func NewEras() *Eras { return &Eras{modern: map[string]bool{}} }

const maxEras = 4096

func (e *Eras) lookup(endpoint string) (modern, known bool) {
	if e == nil {
		return false, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	modern, known = e.modern[endpoint]
	return modern, known
}

func (e *Eras) remember(endpoint string, modern bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.modern[endpoint]; !ok && len(e.modern) >= maxEras {
		for k := range e.modern { // drop one arbitrary entry: it is a cache
			delete(e.modern, k)
			break
		}
	}
	e.modern[endpoint] = modern
}

// endpointOf is an upstream URL without its query and fragment.
func endpointOf(u *url.URL) string {
	return u.Scheme + "://" + u.Host + u.EscapedPath()
}

// Era is what is remembered for an upstream URL: "modern", "legacy", or ""
// when nothing is.
func (e *Eras) Era(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	modern, known := e.lookup(endpointOf(u))
	switch {
	case !known:
		return ""
	case modern:
		return "modern"
	}
	return "legacy"
}

// NewClient validates the upstream URL against the config and returns a client
// that sends header (the injected credential) on every request.
func NewClient(cfg ClientConfig, rawURL string, header http.Header) (*Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("mcp: invalid upstream url %q", rawURL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !cfg.AllowHTTP {
			return nil, errors.New("mcp: plaintext http:// upstream refused (set PAM_UPSTREAM_ALLOW_HTTP to permit)")
		}
	default:
		return nil, fmt.Errorf("mcp: upstream scheme %q is not http(s)", u.Scheme)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: cfg.CA}
	// Never follow redirects: a 3xx could move the injected credential to a host
	// the operator did not register.
	hc := &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{url: rawURL, endpoint: endpointOf(u), header: header.Clone(), http: hc, eras: cfg.Eras, version: Latest}, nil
}

// HTTPError is an upstream answer that is no JSON-RPC message: its status.
type HTTPError struct{ Status int }

func (e *HTTPError) Error() string { return fmt.Sprintf("mcp: upstream returned HTTP %d", e.Status) }

// RPCError is an upstream's JSON-RPC error, with the HTTP status it came with.
type RPCError struct {
	Status  int
	Code    int
	Message string
	Data    json.RawMessage
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("mcp: upstream error %d: %s", e.Code, e.Message)
}

// speaksLegacy reports whether an UnsupportedProtocolVersionError lists a
// revision of the earlier era this client speaks.
func (e *RPCError) speaksLegacy() bool {
	var d struct {
		Supported []string `json:"supported"`
	}
	_ = json.Unmarshal(e.Data, &d)
	for _, v := range d.Supported {
		if IsSupported(v) {
			return true
		}
	}
	return false
}

// Modern reports whether the client speaks the stateless revision.
func (c *Client) Modern() bool { return c.version == Modern }

// Version is the revision the client speaks.
func (c *Client) Version() string { return c.version }

// Initialize finds out which era the upstream speaks and opens it (Phase 55).
// An upstream not remembered is asked server/discover in the modern revision
// and, by the revision's rule, falls back to initialize when the answer is a
// 400 whose body is no modern error, or a method an earlier server does not
// know. An upstream remembered as modern is spoken to as such, and its first
// answer confirms it or sends the client back to initialize; one remembered
// as legacy is initialized, and asked again when it answers as a modern
// server does.
func (c *Client) Initialize(ctx context.Context) error {
	modern, known := c.eras.lookup(c.endpoint)
	if known && modern {
		c.version, c.assumed = Modern, true
		return nil
	}
	if known {
		err := c.initializeLegacy(ctx)
		var re *RPCError
		if err == nil || !errors.As(err, &re) {
			return err
		}
	}
	err := c.discover(ctx)
	if err == nil {
		c.eras.remember(c.endpoint, true)
		return nil
	}
	if !fromEarlierEra(err) {
		return err
	}
	if err := c.initializeLegacy(ctx); err != nil {
		return err
	}
	c.eras.remember(c.endpoint, false)
	return nil
}

// errEarlierEra is a discovery answered with only earlier revisions.
var errEarlierEra = errors.New("mcp: upstream speaks an earlier revision")

// discover asks server/discover in the modern revision.
func (c *Client) discover(ctx context.Context) error {
	c.version = Modern
	var res struct {
		SupportedVersions []string `json:"supportedVersions"`
	}
	if err := c.call(ctx, "server/discover", map[string]any{}, &res); err != nil {
		return err
	}
	for _, v := range res.SupportedVersions {
		if IsModern(v) {
			return nil
		}
	}
	for _, v := range res.SupportedVersions {
		if IsSupported(v) {
			return errEarlierEra
		}
	}
	return fmt.Errorf("mcp: upstream speaks none of this gateway's revisions (%s)", strings.Join(res.SupportedVersions, ", "))
}

// fromEarlierEra reports whether err, the answer to a request in the modern
// revision, says the upstream is of the earlier era: a version refusal that
// lists an earlier revision this client speaks; a JSON-RPC error outside the
// range the modern revision reserves (an earlier server answering a method it
// does not know, or a request outside a session); a 400, 404 or 405 that is no
// JSON-RPC error at all. A modern error is not: the server is modern and
// refused what was sent.
func fromEarlierEra(err error) bool {
	var re *RPCError
	var he *HTTPError
	switch {
	case errors.Is(err, errEarlierEra):
		return true
	case errors.As(err, &re) && re.Code == CodeUnsupportedVersion:
		return re.speaksLegacy()
	case errors.As(err, &re):
		return !IsModernCode(re.Code)
	case errors.As(err, &he):
		return he.Status == http.StatusBadRequest || he.Status == http.StatusNotFound || he.Status == http.StatusMethodNotAllowed
	}
	return false
}

// initializeLegacy performs the earlier era's handshake and records the
// session.
func (c *Client) initializeLegacy(ctx context.Context) error {
	c.version = Latest
	c.session.Store("")
	var res struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": Latest,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "pamvmcp-gateway", "version": "1"},
	}, &res); err != nil {
		return err
	}
	if res.ProtocolVersion != "" && !IsSupported(res.ProtocolVersion) {
		return fmt.Errorf("mcp: upstream speaks unsupported revision %s", res.ProtocolVersion)
	}
	if res.ProtocolVersion != "" {
		c.version = res.ProtocolVersion
	}
	_ = c.notify(ctx, "notifications/initialized")
	return nil
}

// maxPages bounds how many pages of tools are read from one upstream.
const maxPages = 64

// ListTools returns the upstream's tools, every page of them. In the modern
// revision a tool whose x-mcp-header annotations break its rules is left out,
// as a client of that revision must.
func (c *Client) ListTools(ctx context.Context) ([]ToolInfo, error) {
	var all []ToolInfo
	cursor := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return nil, fmt.Errorf("mcp: upstream lists more than %d pages of tools", maxPages)
		}
		var res struct {
			Tools      []ToolInfo `json:"tools"`
			NextCursor string     `json:"nextCursor"`
		}
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		if err := c.call(ctx, "tools/list", params, &res); err != nil {
			return nil, err
		}
		all = append(all, res.Tools...)
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	if !c.Modern() {
		return all, nil
	}
	kept := all[:0]
	schemas := map[string]json.RawMessage{}
	for _, t := range all {
		if ValidHeaderAnnotations(t.InputSchema) != nil {
			continue
		}
		schemas[t.Name] = t.InputSchema
		kept = append(kept, t)
	}
	c.mu.Lock()
	c.schemas = schemas
	c.mu.Unlock()
	return kept, nil
}

// CallTool invokes one upstream tool.
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any) (CallResult, error) {
	var res CallResult
	if args == nil {
		args = map[string]any{}
	}
	err := c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, &res)
	return res, err
}

// Close ends the upstream session (DELETE), best-effort. A modern upstream
// has none.
func (c *Client) Close(ctx context.Context) {
	sid, _ := c.session.Load().(string)
	if sid == "" || c.Modern() {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, nil)
	if err != nil {
		return
	}
	c.setHeaders(req, "", nil)
	if resp, err := c.http.Do(req); err == nil {
		resp.Body.Close()
	}
}

// setHeaders sets the injected credential and the transport headers: in the
// legacy era the negotiated version and the session; in the modern one the
// version and the headers that mirror the body, and no session.
func (c *Client) setHeaders(req *http.Request, method string, params map[string]any) {
	for k, vs := range c.header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set(HeaderProtocolVersion, c.version)
	if !c.Modern() {
		if sid, _ := c.session.Load().(string); sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		return
	}
	req.Header.Set(HeaderMethod, EncodeHeaderValue(method))
	if method != "tools/call" {
		return
	}
	name, _ := params["name"].(string)
	req.Header.Set(HeaderName, EncodeHeaderValue(name))
	args, _ := params["arguments"].(map[string]any)
	c.mu.Lock()
	schema := c.schemas[name]
	c.mu.Unlock()
	if hs, err := ParamHeaders(schema, args); err == nil {
		for k, v := range hs {
			req.Header.Set(k, v)
		}
	}
}

func (c *Client) notify(ctx context.Context, method string) error {
	body, _ := json.Marshal(Request{JSONRPC: "2.0", Method: method})
	resp, err := c.post(ctx, body, method, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// call sends one request and decodes its result into out. The first answer
// to a client that assumed the modern revision from memory confirms it, or
// says the upstream went back to the earlier era: the request was refused,
// not run, so the client initializes and sends it once more.
func (c *Client) call(ctx context.Context, method string, params map[string]any, out any) error {
	err := c.send(ctx, method, params, out)
	if !c.assumed {
		return err
	}
	c.assumed = false
	if err == nil || !fromEarlierEra(err) {
		return err
	}
	if err := c.initializeLegacy(ctx); err != nil {
		return err
	}
	c.eras.remember(c.endpoint, false)
	return c.send(ctx, method, params, out)
}

// send sends one request and decodes its result into out. In the modern
// revision the request carries the client's _meta and the result must be
// complete: a result asking for input the gateway cannot give is an error.
func (c *Client) send(ctx context.Context, method string, params map[string]any, out any) error {
	id := c.nextID.Add(1)
	rawID, _ := json.Marshal(id)
	sent := params
	if c.Modern() {
		sent = map[string]any{}
		for k, v := range params {
			sent[k] = v
		}
		sent["_meta"] = RequestMetaFor("pamvmcp-gateway", "1")
	}
	rawParams, _ := json.Marshal(sent)
	body, _ := json.Marshal(Request{JSONRPC: "2.0", ID: rawID, Method: method, Params: rawParams})
	resp, err := c.post(ctx, body, method, params)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" && !c.Modern() {
		c.session.Store(sid)
	}
	raw, err := c.readResponse(resp, string(rawID))
	if err != nil {
		if resp.StatusCode != http.StatusOK {
			return &HTTPError{Status: resp.StatusCode}
		}
		return err
	}
	var r struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int             `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		if resp.StatusCode != http.StatusOK {
			return &HTTPError{Status: resp.StatusCode}
		}
		return fmt.Errorf("mcp: upstream sent invalid JSON-RPC: %w", err)
	}
	if r.Error != nil {
		return &RPCError{Status: resp.StatusCode, Code: r.Error.Code, Message: r.Error.Message, Data: r.Error.Data}
	}
	if resp.StatusCode != http.StatusOK {
		return &HTTPError{Status: resp.StatusCode}
	}
	if c.Modern() && len(r.Result) > 0 {
		var rt struct {
			ResultType string `json:"resultType"`
		}
		_ = json.Unmarshal(r.Result, &rt)
		switch rt.ResultType {
		case "", ResultComplete:
		case "input_required":
			return errors.New("mcp: upstream asked for input, which the gateway does not give")
		default:
			return fmt.Errorf("mcp: upstream sent an unknown resultType %q", clipRunes(rt.ResultType, 32))
		}
	}
	if out != nil && len(r.Result) > 0 && string(r.Result) != "null" {
		if err := json.Unmarshal(r.Result, out); err != nil {
			return fmt.Errorf("mcp: upstream result shape: %w", err)
		}
	}
	return nil
}

// post sends one message. A 400, 404 or 405 is returned with its body, which
// says which era the upstream is of; any other failure status is an error.
func (c *Client) post(ctx context.Context, body []byte, method string, params map[string]any) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	c.setHeaders(req, method, params)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mcp: upstream unreachable: %w", err)
	}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return resp, nil
	case resp.StatusCode == http.StatusUnauthorized:
		resp.Body.Close()
		return nil, ErrUnauthorized
	case resp.StatusCode == http.StatusForbidden:
		// A token that lacks a scope (Phase 56): the scopes are what a human
		// must be asked for again.
		scope, insufficient := InsufficientScope(resp.Header.Values("WWW-Authenticate"))
		resp.Body.Close()
		if insufficient {
			return nil, &ScopeError{Scope: scope}
		}
		return nil, &HTTPError{Status: http.StatusForbidden}
	case resp.StatusCode == http.StatusBadRequest, resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusMethodNotAllowed:
		return resp, nil
	}
	resp.Body.Close()
	return nil, &HTTPError{Status: resp.StatusCode}
}

// maxUpstreamBody bounds what PAMvMCP will read back from an upstream.
const maxUpstreamBody = 8 << 20

// readResponse returns the JSON-RPC response body, reading either a JSON body
// or the first SSE `data:` message whose id matches.
func (c *Client) readResponse(resp *http.Response, wantID string) ([]byte, error) {
	ct := resp.Header.Get("Content-Type")
	lr := io.LimitReader(resp.Body, maxUpstreamBody)
	if !strings.HasPrefix(ct, "text/event-stream") {
		return io.ReadAll(lr)
	}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 64*1024), maxUpstreamBody)
	var data strings.Builder
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "data:"):
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		case line == "":
			if data.Len() > 0 {
				msg := data.String()
				data.Reset()
				var probe struct {
					ID json.RawMessage `json:"id"`
				}
				if json.Unmarshal([]byte(msg), &probe) == nil && string(probe.ID) == wantID {
					return []byte(msg), nil
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, errors.New("mcp: upstream stream ended without a response")
}
