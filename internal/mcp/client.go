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
// set of injected headers. It speaks JSON responses and the SSE response form.
type Client struct {
	url     string
	header  http.Header
	http    *http.Client
	session atomic.Value // string
	nextID  atomic.Int64
	version string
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
	return &Client{url: rawURL, header: header.Clone(), http: hc, version: Latest}, nil
}

// Initialize performs the lifecycle handshake and records the session.
func (c *Client) Initialize(ctx context.Context) error {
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

// ListTools returns the upstream's tools.
func (c *Client) ListTools(ctx context.Context) ([]ToolInfo, error) {
	var res struct {
		Tools []ToolInfo `json:"tools"`
	}
	if err := c.call(ctx, "tools/list", map[string]any{}, &res); err != nil {
		return nil, err
	}
	return res.Tools, nil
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

// Close ends the upstream session (DELETE), best-effort.
func (c *Client) Close(ctx context.Context) {
	sid, _ := c.session.Load().(string)
	if sid == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.url, nil)
	if err != nil {
		return
	}
	c.setHeaders(req, sid)
	if resp, err := c.http.Do(req); err == nil {
		resp.Body.Close()
	}
}

func (c *Client) setHeaders(req *http.Request, sid string) {
	for k, vs := range c.header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", c.version)
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
}

func (c *Client) notify(ctx context.Context, method string) error {
	body, _ := json.Marshal(Request{JSONRPC: "2.0", Method: method})
	resp, err := c.post(ctx, body)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// call sends one request and decodes its result into out.
func (c *Client) call(ctx context.Context, method string, params any, out any) error {
	id := c.nextID.Add(1)
	rawID, _ := json.Marshal(id)
	rawParams, _ := json.Marshal(params)
	body, _ := json.Marshal(Request{JSONRPC: "2.0", ID: rawID, Method: method, Params: rawParams})
	resp, err := c.post(ctx, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.session.Store(sid)
	}
	raw, err := c.readResponse(resp, string(rawID))
	if err != nil {
		return err
	}
	var r Response
	if err := json.Unmarshal(raw, &r); err != nil {
		return fmt.Errorf("mcp: upstream sent invalid JSON-RPC: %w", err)
	}
	if r.Error != nil {
		return fmt.Errorf("mcp: upstream error %d: %s", r.Error.Code, r.Error.Message)
	}
	if out != nil && r.Result != nil {
		b, _ := json.Marshal(r.Result)
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("mcp: upstream result shape: %w", err)
		}
	}
	return nil
}

func (c *Client) post(ctx context.Context, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	sid, _ := c.session.Load().(string)
	c.setHeaders(req, sid)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mcp: upstream unreachable: %w", err)
	}
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return resp, nil
	}
	if resp.StatusCode == http.StatusUnauthorized {
		resp.Body.Close()
		return nil, ErrUnauthorized
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		resp.Body.Close()
		return nil, fmt.Errorf("mcp: upstream returned HTTP %d", resp.StatusCode)
	}
	return resp, nil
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
