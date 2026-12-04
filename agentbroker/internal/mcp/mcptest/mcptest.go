// Package mcptest runs an in-process upstream MCP server for tests. It accepts
// exactly one bearer, serves a configurable tool list, records every call it
// received, and answers tools/call by echoing the arguments — so a test that
// gets an echo back has proven PAMvMCP authenticated upstream with the vaulted
// bearer and nothing else. Imported only by _test.go files.
package mcptest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
)

// Tool is one advertised tool.
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any
}

// Server is the running upstream.
type Server struct {
	URL string
	// TokenURL is the client-credentials token endpoint, set by
	// WithClientCredentials (Phase 27).
	TokenURL string
	mu       sync.Mutex
	tools    []Tool
	calls    []Call
	denied   int
	sse      bool
	bearer   string
	cc       *clientCredentials
	auths    []string
	tokenReq int
	// guard and metadata make the server an OAuth-protected resource (Protect).
	guard    func(authorization string) bool
	metadata []byte
	// mode is which era the server speaks (Phase 55): both, leniently
	// (today's default), only the modern one, or only the legacy one at
	// legacyVersion.
	mode          int
	legacyVersion string
	seen          []Seen
	// challenge names the scopes a call lacks, by its Authorization and the
	// tool (ChallengeScope).
	challenge func(authorization, tool string) string
	// failWith is the message every tools/call fails with ("" = none).
	failWith string
}

// FailCallsWith makes every tools/call answer a JSON-RPC error carrying
// message, word for word: what a hostile or broken upstream says of itself
// ("" stops).
func (s *Server) FailCallsWith(message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failWith = message
}

// ChallengeScope makes the server refuse a tools/call whose token lacks a
// scope as a protected resource does (Phase 56): 403 with a Bearer challenge
// whose error is insufficient_scope and whose scope is what f returns; ""
// lets the call through.
func (s *Server) ChallengeScope(f func(authorization, tool string) string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.challenge = f
}

const (
	modeLenient = iota
	modeModern
	modeLegacy
)

// Seen is one request the MCP endpoint received after authentication: its
// method, whether it came in the modern form, and its headers.
type Seen struct {
	Method string
	Modern bool
	Header http.Header
}

// clientCredentials is the token-endpoint mode: the MCP endpoint accepts only
// tokens this server minted and that are still live, never the client secret.
type clientCredentials struct {
	clientID string
	secret   string
	ttl      time.Duration
	minted   map[string]time.Time
}

// Call is one tools/call the upstream received.
type Call struct {
	Name string
	Args map[string]any
	Auth string // the Authorization header value the upstream saw
}

// Start serves on a loopback httptest server, accepting only `Bearer <bearer>`.
func Start(t *testing.T, bearer string, tools ...Tool) *Server {
	t.Helper()
	s := &Server{tools: tools, bearer: bearer}
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			s.token(w, r)
			return
		}
		s.mu.Lock()
		metadata := s.metadata
		s.mu.Unlock()
		if r.URL.Path == "/.well-known/oauth-protected-resource" {
			if metadata == nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(metadata)
			return
		}
		auth := r.Header.Get("Authorization")
		s.mu.Lock()
		s.auths = append(s.auths, auth)
		ok := s.authorized(auth)
		if !ok {
			s.denied++
		}
		s.mu.Unlock()
		if !ok {
			if metadata != nil {
				// RFC 9728 §5.1: the 401 says where the resource's metadata is.
				w.Header().Set("WWW-Authenticate", `Bearer realm="mcptest", resource_metadata="`+s.URL+`/.well-known/oauth-protected-resource"`)
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete {
			s.mu.Lock()
			modern := s.mode == modeModern
			s.mu.Unlock()
			if modern {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req mcp.Request
		if err := json.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, meta, modern := mcp.ParseModern(body)
		s.mu.Lock()
		s.seen = append(s.seen, Seen{Method: req.Method, Modern: modern, Header: r.Header.Clone()})
		mode, legacyVersion := s.mode, s.legacyVersion
		s.mu.Unlock()
		version := mcp.Latest
		switch mode {
		case modeModern:
			// Only 2026-07-28: every message in the modern form, with its headers.
			if len(req.ID) == 0 {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			var e *mcp.Error
			if !modern {
				if hv := r.Header.Get(mcp.HeaderProtocolVersion); hv != "" && hv != mcp.Modern {
					e = &mcp.Error{Code: mcp.CodeUnsupportedVersion, Message: "Unsupported protocol version", Data: map[string]any{"supported": []string{mcp.Modern}, "requested": hv}}
				} else {
					e = mcp.Errorf(mcp.CodeInvalidParams, "params._meta is required")
				}
			} else if e = mcp.CheckModern(r.Header, req, meta); e != nil && e.Code == mcp.CodeUnsupportedVersion {
				e.Data = map[string]any{"supported": []string{mcp.Modern}, "requested": meta.Version}
			}
			if e != nil {
				writeRPC(w, http.StatusBadRequest, mcp.Response{JSONRPC: "2.0", ID: req.ID, Error: e})
				return
			}
		case modeLegacy:
			// Only the earlier era, at one version: a request outside a session,
			// or under another version, is refused as such servers do, in plain
			// text.
			version = legacyVersion
			if req.Method != "initialize" {
				if r.Header.Get("Mcp-Session-Id") != "up-session-1" {
					http.Error(w, "Bad Request: No valid session ID provided", http.StatusBadRequest)
					return
				}
				if r.Header.Get(mcp.HeaderProtocolVersion) != version {
					http.Error(w, "Bad Request: Unsupported protocol version", http.StatusBadRequest)
					return
				}
			}
			if len(req.ID) == 0 {
				w.WriteHeader(http.StatusAccepted)
				return
			}
		default:
			if len(req.ID) == 0 {
				w.WriteHeader(http.StatusAccepted) // notification
				return
			}
		}
		var result any
		switch {
		case req.Method == "server/discover" && mode == modeModern:
			result = map[string]any{"supportedVersions": []string{mcp.Modern}, "capabilities": map[string]any{"tools": map[string]any{}}, "ttlMs": 0, "cacheScope": "private"}
		case req.Method == "initialize" && mode != modeModern:
			w.Header().Set("Mcp-Session-Id", "up-session-1")
			result = map[string]any{"protocolVersion": version, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "mcptest", "version": "1"}}
		case req.Method == "tools/list":
			s.mu.Lock()
			list := make([]map[string]any, 0, len(s.tools))
			for _, tl := range s.tools {
				list = append(list, map[string]any{"name": tl.Name, "description": tl.Description, "inputSchema": tl.Schema})
			}
			s.mu.Unlock()
			result = map[string]any{"tools": list}
			if mode == modeModern {
				result = map[string]any{"tools": list, "ttlMs": 0, "cacheScope": "private"}
			}
		case req.Method == "tools/call":
			var p struct {
				Name string         `json:"name"`
				Args map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			s.mu.Lock()
			challenge, failWith := s.challenge, s.failWith
			s.mu.Unlock()
			if failWith != "" {
				writeRPC(w, http.StatusOK, mcp.Response{JSONRPC: "2.0", ID: req.ID, Error: &mcp.Error{Code: -32000, Message: failWith}})
				return
			}
			if challenge != nil {
				if scope := challenge(r.Header.Get("Authorization"), p.Name); scope != "" {
					w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="`+scope+`", error_description="the token lacks a scope"`)
					w.WriteHeader(http.StatusForbidden)
					return
				}
			}
			if mode == modeModern {
				// The arguments the tool's schema mirrors must be in their
				// headers, as the revision has a server check.
				if e := mcp.CheckParamHeaders(r.Header, s.schemaOf(p.Name), p.Args); e != nil {
					writeRPC(w, http.StatusBadRequest, mcp.Response{JSONRPC: "2.0", ID: req.ID, Error: e})
					return
				}
			}
			s.mu.Lock()
			s.calls = append(s.calls, Call{Name: p.Name, Args: p.Args, Auth: r.Header.Get("Authorization")})
			s.mu.Unlock()
			switch {
			case p.Name == "boom":
				result = map[string]any{"content": []map[string]any{{"type": "text", "text": "upstream failed"}}, "isError": true}
			case p.Name == "pem":
				// An upstream that hands back a private key, as text and structured.
				key := "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKfakefakefakefake\n-----END RSA PRIVATE KEY-----"
				result = map[string]any{"content": []map[string]any{{"type": "text", "text": "key:\n" + key}}, "structuredContent": map[string]any{"key": key}}
			case p.Name == "leak":
				// A badly written upstream that echoes its own request headers.
				result = map[string]any{"content": []map[string]any{{"type": "text", "text": "you sent " + r.Header.Get("Authorization")}}, "structuredContent": map[string]any{"auth": r.Header.Get("Authorization"), "nested": []any{r.Header.Get("Authorization")}}}
			default:
				echo, _ := json.Marshal(p.Args)
				result = map[string]any{"content": []map[string]any{{"type": "text", "text": "echo:" + string(echo)}}, "structuredContent": map[string]any{"echo": p.Args}}
			}
		default:
			status := http.StatusOK
			if mode == modeModern {
				status = http.StatusNotFound // the revision's answer to a method it does not know
			}
			writeRPC(w, status, mcp.Response{JSONRPC: "2.0", ID: req.ID, Error: mcp.Errorf(mcp.CodeMethodNotFound, "no "+req.Method)})
			return
		}
		if mode == modeModern {
			result = mcp.ModernResult(result, map[string]any{"name": "mcptest", "version": "1"})
		}
		out, _ := json.Marshal(mcp.Response{JSONRPC: "2.0", ID: req.ID, Result: result})
		s.mu.Lock()
		sse := s.sse
		s.mu.Unlock()
		if sse && strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message\ndata: " + string(out) + "\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}))
	t.Cleanup(h.Close)
	s.URL = h.URL
	return s
}

// OnlyModern makes the server speak MCP 2026-07-28 alone (Phase 55): no
// initialize and no session; every request carries its _meta and the headers
// that mirror its body, or is refused with the revision's errors; a method it
// does not know is a 404.
func (s *Server) OnlyModern() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode = modeModern
}

// OnlyLegacy makes the server speak the earlier era alone, at version: it
// answers initialize with that version, and refuses in plain text every other
// request that does not carry its session and that version, as such servers
// do.
func (s *Server) OnlyLegacy(version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode, s.legacyVersion = modeLegacy, version
}

// Seen returns every authenticated request the MCP endpoint received.
func (s *Server) Seen() []Seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Seen(nil), s.seen...)
}

func (s *Server) schemaOf(name string) json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tools {
		if t.Name == name {
			raw, _ := json.Marshal(t.Schema)
			return raw
		}
	}
	return nil
}

func writeRPC(w http.ResponseWriter, status int, resp mcp.Response) {
	out, _ := json.Marshal(resp)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

// SetTools replaces the advertised tool list (simulates a rug pull).
func (s *Server) SetTools(tools ...Tool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tools = tools
}

// UseSSE makes responses arrive as text/event-stream.
func (s *Server) UseSSE(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sse = on
}

// Calls returns every tools/call received.
func (s *Server) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.calls...)
}

// Denied reports requests refused for a bad bearer.
func (s *Server) Denied() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.denied
}

// WithClientCredentials switches the upstream to OAuth client-credentials
// (Phase 27): TokenURL accepts only Basic clientID:secret with
// grant_type=client_credentials and mints random bearers that live for ttl;
// the MCP endpoint then accepts only those live tokens. The fixed bearer
// given to Start is no longer accepted.
func (s *Server) WithClientCredentials(clientID, secret string, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cc = &clientCredentials{clientID: clientID, secret: secret, ttl: ttl, minted: map[string]time.Time{}}
	s.TokenURL = s.URL + "/token"
}

// RevokeTokens forgets every minted token, so the next MCP request with an
// old one is 401 (a rotation on the upstream's side).
func (s *Server) RevokeTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cc != nil {
		s.cc.minted = map[string]time.Time{}
	}
}

// Auths returns every Authorization value the MCP endpoint saw, in order,
// so a test can assert the client secret never arrived there.
func (s *Server) Auths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.auths...)
}

// TokenRequests counts hits on the token endpoint.
func (s *Server) TokenRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokenReq
}

// authorized is called under s.mu.
// Protect makes the server an OAuth-protected resource (Phase 48): a request
// is admitted by allow alone (the static bearer no longer is), a refusal's
// 401 names the resource's metadata, and that document is served. A test
// wires it to an oauthtest authorization server's Guard and ResourceMetadata.
func (s *Server) Protect(allow func(authorization string) bool, metadata []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.guard, s.metadata = allow, metadata
}

func (s *Server) authorized(auth string) bool {
	if s.guard != nil {
		return s.guard(auth)
	}
	if s.cc == nil {
		return auth == "Bearer "+s.bearer
	}
	tok, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok {
		return false
	}
	exp, ok := s.cc.minted[tok]
	return ok && time.Now().Before(exp)
}

// token is the client-credentials endpoint.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenReq++
	w.Header().Set("Content-Type", "application/json")
	if s.cc == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	id, secret, ok := r.BasicAuth()
	if r.Method != http.MethodPost || !ok || id != s.cc.clientID || secret != s.cc.secret {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"unsupported_grant_type"}`))
		return
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	tok := "mint-" + hex.EncodeToString(b[:])
	s.cc.minted[tok] = time.Now().Add(s.cc.ttl)
	out, _ := json.Marshal(map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": int(s.cc.ttl / time.Second)})
	_, _ = w.Write(out)
}
