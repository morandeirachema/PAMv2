package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 28 — OAuth 2.1 protected resource. The MCP authorization specification
// prescribes OAuth 2.1 for HTTP transports: a client that is refused learns
// from the 401's WWW-Authenticate where the resource's metadata lives (RFC
// 9728), reads which authorization servers mint tokens for it, obtains a
// token naming the resource (RFC 8707) with the scopes it needs, and presents
// it as the bearer. PAMvMCP is the protected resource; it issues nothing.
// Everything in this file is inert until PAM_OAUTH_RESOURCE is set: static
// keys and the workload tokens of Phase 26 keep working exactly as before.
//
// Two scopes: pam:inventory admits the listings (tools/list, list_targets,
// list_credentials); pam:tools admits every other tools/call (collect_result
// and withdraw_call among them), broker/resume and broker/withdraw. Opening a session (initialize, ping) needs either. A
// token from an issuer marked `scopes: ignore` is not gated at all, which is
// what attested workload tokens (Kubernetes service accounts, SPIFFE JWT-SVIDs,
// neither of which carries a scope) need.

// Scopes the resource understands, advertised in its metadata.
const (
	ScopeInventory = "pam:inventory"
	ScopeTools     = "pam:tools"
	// scopeAny marks a method either scope admits.
	scopeAny = "*"
)

// ActionInsufficientScope is the primary-trail row for a valid token that is
// not scoped for what it asked; the actor is the agent.
const ActionInsufficientScope = store.ActionInsufficientScope

// CodeInsufficientScope is the JSON-RPC error a scope refusal carries beside
// the HTTP 403 (a server-defined code, per the JSON-RPC 2.0 reserved range).
const CodeInsufficientScope = -32001

// wellKnownPath is the RFC 9728 path; the resource's own path is appended to
// it (§3.1), and the root form is served too for clients that only know that.
const wellKnownPath = "/.well-known/oauth-protected-resource"

var scopesSupported = []string{ScopeInventory, ScopeTools}

// oauthRoutes publishes the protected-resource metadata on the front door's
// mux. Nothing is registered without a resource, so the well-known path is a
// 404 then, as it is on the administration listener.
func (s *Server) oauthRoutes(m *http.ServeMux) {
	if s.opts.OAuthResource == "" {
		return
	}
	m.HandleFunc("GET "+wellKnownPath, s.protectedResourceMetadata)
	if p := s.resourcePath(); p != "" {
		m.HandleFunc("GET "+wellKnownPath+p, s.protectedResourceMetadata)
	}
}

// protectedResourceMetadata is the RFC 9728 document: unauthenticated and
// cacheable, it says nothing a client could not learn by being refused.
func (s *Server) protectedResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 s.opts.OAuthResource,
		"authorization_servers":    s.authorizationServers(),
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         scopesSupported,
		"resource_name":            "PAMv2 agent broker",
	})
}

// authorizationServers is the advertised list: the operator's override, else
// every issuer PAMvMCP trusts, sorted so replicas agree.
func (s *Server) authorizationServers() []string {
	if len(s.opts.OAuthAuthorizationServers) > 0 {
		return append([]string(nil), s.opts.OAuthAuthorizationServers...)
	}
	out := []string{}
	if s.opts.Issuers != nil {
		if v := s.opts.Issuers(); v != nil {
			out = append(out, v.Issuers()...)
		}
	}
	sort.Strings(out)
	return out
}

// resourcePath is the resource identifier's path with no trailing slash ("" at
// the root).
func (s *Server) resourcePath() string {
	u, err := url.Parse(s.opts.OAuthResource)
	if err != nil {
		return ""
	}
	p := strings.TrimRight(u.Path, "/")
	if p == "" || !strings.HasPrefix(p, "/") {
		return ""
	}
	return p
}

// metadataURL is where the challenge sends a client: the well-known path with
// the resource's path inserted after it (RFC 9728 §3.1), on the resource's
// origin.
func (s *Server) metadataURL() string {
	u, err := url.Parse(s.opts.OAuthResource)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host + wellKnownPath + s.resourcePath()
}

// bearerChallenge is the WWW-Authenticate value for a 401 or 403 on the MCP
// front door: the realm, the caller's parameters, and (with a resource
// configured) the discovery hint the MCP authorization flow starts from.
func (s *Server) bearerChallenge(params ...string) string {
	parts := append([]string{`realm="pamvmcp"`}, params...)
	if s.opts.OAuthResource != "" {
		parts = append(parts, `resource_metadata="`+s.metadataURL()+`"`)
	}
	return "Bearer " + strings.Join(parts, ", ")
}

// requiredScope maps one JSON-RPC request to the scope it needs: scopeAny for
// the session plumbing, ScopeInventory for the listings, ScopeTools for every
// action, "" for a method the dispatcher will answer as unknown.
func requiredScope(req mcp.Request) string {
	switch req.Method {
	case "initialize", "notifications/initialized", "ping", "server/discover":
		return scopeAny
	case "tools/list":
		return ScopeInventory
	case "tools/call":
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &p)
		switch p.Name {
		case "list_targets", "list_credentials":
			return ScopeInventory
		}
		// Every other tool, collect_result and withdraw_call included (Phase
		// 45): they are held to the scope their methods are.
		return ScopeTools
	case "broker/resume", "broker/withdraw", mcp.MethodTasksGet, mcp.MethodTasksUpdate, mcp.MethodTasksCancel:
		// A task is a parked call (Phase 66): held to the scope its
		// collection always was.
		return ScopeTools
	}
	return ""
}

func hasScope(have []string, need string) bool {
	for _, s := range have {
		if s == need || (need == scopeAny && (s == ScopeInventory || s == ScopeTools)) {
			return true
		}
	}
	return false
}

// scopeRefusal gates the body by the identity's scopes before anything is
// dispatched, chained or counted. It returns false when the body may proceed;
// otherwise it has answered 403 with the insufficient_scope challenge and a
// JSON-RPC error per refused item (an array when the body was a batch), and
// recorded the refusal under the agent at most once a minute.
func (s *Server) scopeRefusal(w http.ResponseWriter, r *http.Request, id *agentid.Identity, body []byte) bool {
	if s.opts.OAuthResource == "" || id.Scopes == nil {
		return false
	}
	reqs := mcp.Requests(body)
	var refused []mcp.Response
	// method, tool and missing all describe the FIRST REFUSED request, which in
	// a batch need not be the first one sent (gap G54).
	missing, tool, method := "", "", ""
	for _, req := range reqs {
		need := requiredScope(req)
		if need == "" || hasScope(id.Scopes, need) {
			continue
		}
		if missing == "" {
			missing, method = need, req.Method
			if need == scopeAny {
				missing = ScopeInventory
			}
			if req.Method == "tools/call" {
				var p struct {
					Name string `json:"name"`
				}
				_ = json.Unmarshal(req.Params, &p)
				tool = p.Name
			}
		}
		rid := req.ID
		if len(rid) == 0 {
			rid = json.RawMessage("null")
		}
		refused = append(refused, mcp.Response{JSONRPC: "2.0", ID: rid, Error: mcp.Errorf(CodeInsufficientScope, "insufficient scope: this token lacks "+missing)})
	}
	if len(refused) == 0 {
		return false
	}
	s.auditScopeRefusal(r, id, method, tool, missing)
	w.Header().Set("WWW-Authenticate", s.bearerChallenge(`error="insufficient_scope"`, `scope="`+missing+`"`))
	if len(mcp.Requests(body)) > 1 || strings.HasPrefix(strings.TrimSpace(string(body)), "[") {
		writeJSON(w, http.StatusForbidden, refused)
		return true
	}
	writeJSON(w, http.StatusForbidden, refused[0])
	return true
}

// scopeAuditStamps remembers when each agent's last scope refusal was recorded
// so a looping client writes one trail row a minute, not one per request.
type scopeAuditStamps struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (s *Server) auditScopeRefusal(r *http.Request, id *agentid.Identity, method, tool, missing string) {
	now := time.Now()
	s.scopeAudit.mu.Lock()
	if s.scopeAudit.last == nil {
		s.scopeAudit.last = map[string]time.Time{}
	}
	if t, ok := s.scopeAudit.last[id.AgentName]; ok && now.Sub(t) < time.Minute {
		s.scopeAudit.mu.Unlock()
		return
	}
	s.scopeAudit.last[id.AgentName] = now
	// Bound the map: stamps older than a minute are dead weight.
	for k, t := range s.scopeAudit.last {
		if now.Sub(t) >= time.Minute {
			delete(s.scopeAudit.last, k)
		}
	}
	s.scopeAudit.mu.Unlock()
	detail := "method:" + broker.Field(method, 32) + " scope:" + broker.Field(missing, 32) + " owner:" + broker.Field(id.OnBehalfOf, 64)
	if tool != "" {
		detail += " tool:" + broker.Field(tool, 64)
	}
	s.audit(r.Context(), id.AgentName, ActionInsufficientScope, detail+" via:mcp")
}
