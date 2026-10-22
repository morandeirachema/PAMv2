// Package mcptest runs an in-process upstream MCP server for tests. It accepts
// exactly one bearer, serves a configurable tool list, records every call it
// received, and answers tools/call by echoing the arguments — so a test that
// gets an echo back has proven PAMvMCP authenticated upstream with the vaulted
// bearer and nothing else. Imported only by _test.go files.
package mcptest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/morandeirachema/pamvmcp/internal/mcp"
)

// Tool is one advertised tool.
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any
}

// Server is the running upstream.
type Server struct {
	URL    string
	mu     sync.Mutex
	tools  []Tool
	calls  []Call
	denied int
	sse    bool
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
	s := &Server{tools: tools}
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+bearer {
			s.mu.Lock()
			s.denied++
			s.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var req mcp.Request
		if err := json.Unmarshal(body, &req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(req.ID) == 0 {
			w.WriteHeader(http.StatusAccepted) // notification
			return
		}
		var result any
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "up-session-1")
			result = map[string]any{"protocolVersion": mcp.Latest, "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "mcptest", "version": "1"}}
		case "tools/list":
			s.mu.Lock()
			list := make([]map[string]any, 0, len(s.tools))
			for _, tl := range s.tools {
				list = append(list, map[string]any{"name": tl.Name, "description": tl.Description, "inputSchema": tl.Schema})
			}
			s.mu.Unlock()
			result = map[string]any{"tools": list}
		case "tools/call":
			var p struct {
				Name string         `json:"name"`
				Args map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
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
			out, _ := json.Marshal(mcp.Response{JSONRPC: "2.0", ID: req.ID, Error: mcp.Errorf(mcp.CodeMethodNotFound, "no "+req.Method)})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(out)
			return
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
