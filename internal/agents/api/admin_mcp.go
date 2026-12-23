package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/mcp"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// Phase 30 — a read-only MCP surface for humans' own assistants. A human's
// Claude Desktop, IDE assistant or chatbot connects to /admin/mcp on the
// ADMINISTRATION listener with that human's own token and gets a tool table
// that reads what the human may read through REST and writes nothing: no
// approve, no create, no kill. It is not the broker: nothing here is a
// privileged action on a target, so there is no policy, no chain row, no
// parked call. Every call is recorded in the primary trail under the human,
// with the client the assistant declared, and the per-agent call rate applies
// per human. Off by default (PAM_ADMIN_MCP).

// Administration-MCP action names (primary trail, actor is the human). The
// literals live in store/actions.go because the rate is counted by them.
const (
	ActionAdminMCPToolCall    = store.ActionAdminMCPToolCall
	ActionAdminMCPRateLimited = store.ActionAdminMCPRateLimited
)

// adminMCPResultCap bounds one tool result in bytes. A listing that does not
// fit is an error that says to narrow the request, never a silent cut.
const adminMCPResultCap = 256 << 10

// adminToolPrefix namespaces the table so an assistant that also speaks to
// other servers cannot confuse PAMvMCP's inventory with theirs.
const adminToolPrefix = "pam___"

// adminTool is one read-only entry of the table: the capability is the same
// one its REST twin is gated by, so the assistant sees what the human sees.
type adminTool struct {
	name, description string
	schema            map[string]any
	cap               auth.Capability
	run               func(ctx context.Context, s *Server, p *auth.Principal, args map[string]any) (any, error)
}

// adminRateMemo remembers, per human, when this replica last wrote a
// rate-limit row, so a throttled assistant retrying in a loop does not flood
// the trail with the refusal it is being told about.
type adminRateMemo struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (m *adminRateMemo) shouldRecord(user string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.last == nil {
		m.last = map[string]time.Time{}
	}
	if t, ok := m.last[user]; ok && now.Sub(t) < time.Minute {
		return false
	}
	m.last[user] = now
	return true
}

// adminMCPRoutes registers the surface on the administration mux only. It is
// called with s.mux; the agent listener's mux never sees it.
func (s *Server) adminMCPRoutes(m *http.ServeMux) {
	if !s.opts.AdminMCP {
		return
	}
	m.HandleFunc("POST /admin/mcp", s.originGuard(s.humanAuth(s.serveAdminMCP)))
	m.HandleFunc("DELETE /admin/mcp", s.originGuard(s.humanAuth(s.closeAdminMCP)))
	m.HandleFunc("GET /admin/mcp", s.originGuard(s.humanAuth(func(w http.ResponseWriter, _ *http.Request, _ *auth.Principal) {
		w.Header().Set("Allow", "POST, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "this server does not open server-initiated streams")
	})))
}

type humanHandler func(w http.ResponseWriter, r *http.Request, p *auth.Principal)

// humanAuth resolves a human exactly as authz does (X-API-Key or a bearer,
// through the resolver, behind the failed-authentication throttle) without
// gating on one capability: the tool table gates per tool. An agent key never
// resolves as a human, so it is the same opaque 401 as a wrong token.
func (s *Server) humanAuth(next humanHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if s.opts.AuthFailures.Exceeded(ip) {
			writeError(w, http.StatusTooManyRequests, "too many failed authentications; slow down")
			return
		}
		key := r.Header.Get("X-API-Key")
		if key == "" {
			if h := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(h), "bearer ") {
				key = strings.TrimSpace(h[7:])
			}
		}
		p, err := s.resolver.Resolve(r.Context(), key)
		if err != nil {
			s.opts.AuthFailures.Allow(ip) // counts the failure (gap G5)
			w.Header().Set("WWW-Authenticate", `Bearer realm="pamvmcp"`)
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !s.passesSourceGates(w, r, p, ip) {
			return
		}
		next(w, r, p)
	}
}

// adminSubject is the session owner a human's run is bound to. The bootstrap
// administrator has no user row and a reserved name, so it gets its own form.
func adminSubject(p *auth.Principal) string {
	if p.Bootstrap {
		return "user:bootstrap"
	}
	return "user:" + p.Name
}

// serveAdminMCP is POST /admin/mcp: the same transport rules as the agent front
// door (body bound, both eras since Phase 55; in the earlier one initialize
// opens a session, every other request must carry a session THIS human
// opened, batches as the agent side), with a dispatcher that reads and never
// writes.
func (s *Server) serveAdminMCP(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large or unreadable")
		return
	}
	if req, meta, modern := modernRequest(r, body); modern {
		s.serveModern(w, r, body, req, meta, nil, s.adminModernDispatcher(p, meta.Client), s.adminServerInfo())
		return
	}
	if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !mcp.IsSupported(v) {
		if mcp.IsModern(v) {
			// Only an initialize or a batch reaches here under this header.
			writeError(w, http.StatusBadRequest, "MCP-Protocol-Version "+v+" is served without initialize and without batches: send each request on its own, with its version in params._meta")
			return
		}
		writeError(w, http.StatusBadRequest, "unsupported MCP-Protocol-Version "+v+"; this server speaks "+strings.Join(mcp.AllVersions(), ", "))
		return
	}
	subject := adminSubject(p)
	var sess *mcp.Session
	if mcp.MethodOf(body) == "initialize" {
		if sid := r.Header.Get("Mcp-Session-Id"); sid != "" && s.sessions.Get(sid, subject) != nil {
			writeError(w, http.StatusBadRequest, "session already initialized; drop Mcp-Session-Id to start a new run")
			return
		}
		var pv struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		var req struct {
			Params json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(body, &req)
		_ = json.Unmarshal(req.Params, &pv)
		sess = s.sessions.Open(subject, mcp.Negotiate(pv.ProtocolVersion))
		if sess == nil {
			writeError(w, http.StatusInternalServerError, "cannot open session")
			return
		}
		w.Header().Set("Mcp-Session-Id", sess.ID)
	} else {
		sid := r.Header.Get("Mcp-Session-Id")
		if sid == "" {
			writeError(w, http.StatusBadRequest, "Mcp-Session-Id is required after initialize")
			return
		}
		sess = s.sessions.Get(sid, subject)
		if sess == nil {
			writeError(w, http.StatusNotFound, "unknown session; initialize again")
			return
		}
		if mcp.ContainsMethod(body, "initialize") {
			writeError(w, http.StatusBadRequest, "session already initialized; drop Mcp-Session-Id to start a new run")
			return
		}
	}
	resp, ok := s.adminDispatcher(p, sess).HandleBatch(r.Context(), body)
	if !ok {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// closeAdminMCP is DELETE /admin/mcp: forgets this replica's cached client
// provenance for the session; the signed id expires on its own.
func (s *Server) closeAdminMCP(w http.ResponseWriter, r *http.Request, p *auth.Principal) {
	sid := r.Header.Get("Mcp-Session-Id")
	if sess := s.sessions.Get(sid, adminSubject(p)); sess != nil {
		s.sessions.Close(sid)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeError(w, http.StatusNotFound, "unknown session")
}

// adminDispatcher is the JSON-RPC method table bound to one human and their
// session. tools/list shows the tools the role can use; tools/call refuses the
// rest with an error and a trail row, so a probe is recorded, not silent.
func (s *Server) adminDispatcher(p *auth.Principal, sess *mcp.Session) mcp.Dispatcher {
	d := s.adminMethods(p, func() string { return s.sessions.Get(sess.ID, adminSubject(p)).Client() })
	d["initialize"] = func(_ context.Context, params json.RawMessage) (any, *mcp.Error) {
		var in struct {
			ClientInfo struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		}
		_ = json.Unmarshal(params, &in)
		if in.ClientInfo.Name != "" {
			s.sessions.SetClient(sess.ID, strings.TrimSuffix(in.ClientInfo.Name+"/"+in.ClientInfo.Version, "/"))
		}
		return map[string]any{
			"protocolVersion": sess.Version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      s.adminServerInfo(),
			"instructions":    adminInstructions(p),
		}, nil
	}
	d["notifications/initialized"] = func(context.Context, json.RawMessage) (any, *mcp.Error) { return nil, nil }
	d["ping"] = func(context.Context, json.RawMessage) (any, *mcp.Error) { return map[string]any{}, nil }
	return d
}

func (s *Server) adminServerInfo() map[string]any {
	return map[string]any{"name": "pamvmcp-admin", "version": s.opts.Version}
}

func adminInstructions(p *auth.Principal) string {
	return "Read-only administration tools, answering as " + p.Name + " (" + string(p.Role) + "). " +
		"They list and verify; nothing here approves, creates, changes or stops anything. Every call is recorded."
}

// adminModernDispatcher is the method table of a modern request at the
// administration surface (Phase 55): its methods, with the client the request
// declares, and server/discover in place of initialize.
func (s *Server) adminModernDispatcher(p *auth.Principal, client string) mcp.Dispatcher {
	d := s.adminMethods(p, func() string { return client })
	list := d["tools/list"]
	d["tools/list"] = func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
		res, e := list(ctx, params)
		if e != nil {
			return nil, e
		}
		return cacheHints(res.(map[string]any), 0), nil
	}
	d["server/discover"] = func(context.Context, json.RawMessage) (any, *mcp.Error) {
		return cacheHints(map[string]any{
			"supportedVersions": mcp.AllVersions(),
			"capabilities":      map[string]any{"tools": map[string]any{"listChanged": false}},
			"instructions":      adminInstructions(p),
		}, discoverTTL), nil
	}
	return d
}

// adminMethods are the administration surface's methods in both eras, bound
// to one human and the client they declared.
func (s *Server) adminMethods(p *auth.Principal, clientOf func() string) mcp.Dispatcher {
	return mcp.Dispatcher{
		"tools/list": func(context.Context, json.RawMessage) (any, *mcp.Error) {
			out := make([]map[string]any, 0, len(adminTools))
			for _, t := range adminTools {
				if p.Can(t.cap) {
					out = append(out, map[string]any{"name": t.name, "description": t.description, "inputSchema": t.schema})
				}
			}
			return map[string]any{"tools": out}, nil
		},
		"tools/call": func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
			var in struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			if err := json.Unmarshal(params, &in); err != nil || in.Name == "" {
				return nil, mcp.Errorf(mcp.CodeInvalidParams, "tools/call requires a name")
			}
			if in.Arguments == nil {
				in.Arguments = map[string]any{}
			}
			client := clientOf()
			record := func(status, reason string) {
				d := fmt.Sprintf("tool:%s client:%s status:%s", broker.Field(in.Name, 64), broker.Field(client, 64), status)
				if reason != "" {
					d += " reason:" + broker.Field(reason, 160)
				}
				s.audit(ctx, p.Name, ActionAdminMCPToolCall, d)
			}
			// The human's call rate is the agents' rate, counted from the rows
			// this surface writes, so N replicas enforce one limit (gap G16).
			if s.opts.RatePerMin > 0 {
				n, err := s.store.CountAuditActions(ctx, p.Name, []string{ActionAdminMCPToolCall}, time.Now().Add(-time.Minute))
				if err != nil {
					s.log.Error("admin mcp rate count failed; refusing call", "user", p.Name, "err", err)
					return nil, mcp.Errorf(mcp.CodeInternal, "audit log unavailable; call refused")
				}
				if n >= s.opts.RatePerMin {
					if s.adminRate.shouldRecord(p.Name, time.Now()) {
						s.audit(ctx, p.Name, ActionAdminMCPRateLimited, fmt.Sprintf("tool:%s client:%s rate:%d used:%d", broker.Field(in.Name, 64), broker.Field(client, 64), s.opts.RatePerMin, n))
					}
					return nil, mcp.Errorf(mcp.CodeInvalidParams, fmt.Sprintf("rate limit of %d calls per minute exceeded; slow down", s.opts.RatePerMin))
				}
			}
			t := adminToolNamed(in.Name)
			if t == nil {
				record("refused", "unknown tool")
				return nil, mcp.Errorf(mcp.CodeInvalidParams, "unknown tool: "+broker.Field(in.Name, 64))
			}
			if !p.Can(t.cap) {
				record("refused", "requires "+t.cap.String())
				return nil, mcp.Errorf(mcp.CodeInvalidParams, "forbidden: "+t.name+" requires "+t.cap.String())
			}
			if err := checkAdminArgs(t, in.Arguments); err != nil {
				record("refused", err.Error())
				return nil, mcp.Errorf(mcp.CodeInvalidParams, err.Error())
			}
			res, err := t.run(ctx, s, p, in.Arguments)
			if err != nil {
				record("failed", err.Error())
				return nil, mcp.Errorf(mcp.CodeInternal, err.Error())
			}
			raw, err := json.Marshal(res)
			if err != nil {
				record("failed", "result not serialisable")
				return nil, mcp.Errorf(mcp.CodeInternal, "result not serialisable")
			}
			if len(raw) > adminMCPResultCap {
				record("failed", fmt.Sprintf("result of %d bytes exceeds %d", len(raw), adminMCPResultCap))
				return nil, mcp.Errorf(mcp.CodeInternal, fmt.Sprintf("result of %d bytes exceeds the %d-byte cap; narrow the request (limit, target, agent)", len(raw), adminMCPResultCap))
			}
			record("executed", "")
			return map[string]any{
				"content":           []map[string]any{{"type": "text", "text": string(raw)}},
				"structuredContent": json.RawMessage(raw),
				"isError":           false,
			}, nil
		},
	}
}

func adminToolNamed(name string) *adminTool {
	for i := range adminTools {
		if adminTools[i].name == name {
			return &adminTools[i]
		}
	}
	return nil
}

// checkAdminArgs holds the arguments to the tool's schema: every property
// declared, no property undeclared, the declared type. The schemas are flat
// objects of strings and integers, so the check is small and exact.
func checkAdminArgs(t *adminTool, args map[string]any) error {
	props, _ := t.schema["properties"].(map[string]any)
	for k, v := range args {
		spec, ok := props[k].(map[string]any)
		if !ok {
			return fmt.Errorf("unknown argument %q", k)
		}
		switch spec["type"] {
		case "string":
			if _, ok := v.(string); !ok {
				return fmt.Errorf("argument %q must be a string", k)
			}
		case "integer":
			f, ok := v.(float64)
			if !ok || f != float64(int64(f)) {
				return fmt.Errorf("argument %q must be an integer", k)
			}
		}
	}
	return nil
}

func argString(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func argInt(args map[string]any, key string) int {
	f, _ := args[key].(float64)
	return int(f)
}

func noArgs() map[string]any {
	return map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}
}

func argsOf(props map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": props, "additionalProperties": false}
}

// approverOf projects a human onto the broker's approver: the name, the
// groups the policy's `approvers:` is matched against, and the admin flag.
func approverOf(p *auth.Principal) broker.Approver {
	return broker.Approver{Name: p.Name, Groups: p.ApproverGroups(), IsAdmin: p.IsAdmin()}
}

// adminTools is the whole table. Each entry runs the same store or broker
// function its REST twin runs and is gated by the same capability; none of
// them writes anything but the trail's rows of the read.
var adminTools = []adminTool{
	{
		name:        adminToolPrefix + "list_targets",
		description: "List every target in the inventory (name, kind, host, database or URL). Same as GET /api/targets.",
		schema:      noArgs(),
		cap:         auth.CapReadInventory,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, _ map[string]any) (any, error) {
			ts, err := s.store.ListTargets(ctx)
			if err != nil {
				return nil, fmt.Errorf("store error")
			}
			return ts, nil
		},
	},
	{
		name:        adminToolPrefix + "list_grants",
		description: "List grants (agent → target), all or for one target by name, with expiry, who granted and why, and last use. Same as GET /api/targets/{id}/grants.",
		schema:      argsOf(map[string]any{"target": map[string]any{"type": "string", "description": "target name; omit for every target"}}),
		cap:         auth.CapReadInventory,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, args map[string]any) (any, error) {
			var id int64
			if name := argString(args, "target"); name != "" {
				t, err := s.store.GetTargetByName(ctx, name)
				if err != nil {
					return nil, fmt.Errorf("target not found")
				}
				id = t.ID
			}
			gs, err := s.store.ListGrants(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("store error")
			}
			return gs, nil
		},
	},
	{
		name:        adminToolPrefix + "list_agents",
		description: "List every agent: owner, status, kind, environment, expiry, last use. Same as GET /api/agents (administrators).",
		schema:      noArgs(),
		cap:         auth.CapManageAgents,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, _ map[string]any) (any, error) {
			ks, err := s.store.ListAgentKeys(ctx)
			if err != nil {
				return nil, fmt.Errorf("store error")
			}
			return ks, nil
		},
	},
	{
		name:        adminToolPrefix + "list_approvals",
		description: "List the parked tool calls YOU may decide (your approver groups; four-eyes applies). Deciding happens in the console or REST, never here. Same as GET /api/approvals.",
		schema:      noArgs(),
		cap:         auth.CapApprove,
		run: func(ctx context.Context, s *Server, p *auth.Principal, _ map[string]any) (any, error) {
			q, err := s.opts.Broker.PendingApprovalsFor(ctx, approverOf(p))
			if err != nil {
				return nil, fmt.Errorf("store error")
			}
			if q == nil {
				q = []broker.PendingApproval{}
			}
			return s.withPurposes(ctx, q), nil
		},
	},
	{
		name:        adminToolPrefix + "list_runs",
		description: "List agent runs (an MCP session each, or a modern client's run keyed by its credential; era says which): agent, owner, client, activity, executed/denied/pending counts, newest first. Same as GET /api/runs.",
		schema:      argsOf(map[string]any{"limit": map[string]any{"type": "integer", "description": "at most this many runs (default 100, max 5000)"}}),
		cap:         auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, args map[string]any) (any, error) {
			runs, err := s.store.ListRuns(ctx, store.ClampAuditLimit(argInt(args, "limit")))
			if err != nil {
				return nil, fmt.Errorf("store error")
			}
			return runViews(runs, s.stoppedRuns(ctx)), nil
		},
	},
	{
		name:        adminToolPrefix + "get_run",
		description: "One run's chain events oldest first: what the agent asked, what policy said, what ran, what a human decided, what was collected. Same as GET /api/runs/{session}.",
		schema:      argsOf(map[string]any{"session": map[string]any{"type": "string", "description": "the run's session id, from list_runs"}}),
		cap:         auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, args map[string]any) (any, error) {
			sess := argString(args, "session")
			if sess == "" {
				return nil, fmt.Errorf("session is required")
			}
			evs, err := s.store.ListChainBySession(ctx, sess)
			if err != nil {
				return nil, fmt.Errorf("store error")
			}
			if len(evs) == 0 {
				return nil, fmt.Errorf("no such run")
			}
			return map[string]any{"session_id": sess, "agent": evs[0].Actor, "owner": evs[0].OnBehalfOf, "events": evs}, nil
		},
	},
	{
		name:        adminToolPrefix + "get_result",
		description: "The result one executed call returned to the agent, as retained by session recording (redacted and capped exactly as the agent saw it), with verified=true when it matches the executed chain row's digest. Same as GET /api/runs/{session}/results/{call}.",
		schema: argsOf(map[string]any{
			"session": map[string]any{"type": "string", "description": "the run's session id, from list_runs"},
			"call":    map[string]any{"type": "string", "description": "the call id, from get_run"},
		}),
		cap: auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, p *auth.Principal, args map[string]any) (any, error) {
			sess, call := argString(args, "session"), argString(args, "call")
			if sess == "" || call == "" {
				return nil, fmt.Errorf("session and call are required")
			}
			// The same function, and so the same run.result_read row, as REST.
			return s.readCallResult(ctx, p, sess, call)
		},
	},
	{
		name:        adminToolPrefix + "audit_tail",
		description: "The newest primary-trail rows (who did what, when), newest first. Same as GET /api/audit.",
		schema:      argsOf(map[string]any{"limit": map[string]any{"type": "integer", "description": "at most this many rows (default 100, max 5000)"}}),
		cap:         auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, args map[string]any) (any, error) {
			evs, err := s.store.ListAudit(ctx, store.ClampAuditLimit(argInt(args, "limit")))
			if err != nil {
				return nil, fmt.Errorf("store error")
			}
			return evs, nil
		},
	},
	{
		name:        adminToolPrefix + "verify_chain",
		description: "Recompute every HMAC of the audit chain and report whether history is intact (ok, count, broke_at_id). Same as GET /api/audit/verify.",
		schema:      noArgs(),
		cap:         auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, p *auth.Principal, _ map[string]any) (any, error) {
			res, err := s.opts.Broker.Chain().Verify(ctx, 0)
			if err != nil {
				return nil, fmt.Errorf("chain unreadable")
			}
			// The same row the REST verification writes, so a verification is
			// recorded whichever door it came through.
			s.audit(ctx, p.Name, "audit.verify", fmt.Sprintf("ok:%t count:%d broke_at:%d truncated:%t", res.OK, res.Count, res.BrokeAtID, res.Truncated))
			return res, nil
		},
	},
	{
		name:        adminToolPrefix + "posture",
		description: "The inventory's posture now: agents by status, standing against time-bound grants, access-review coverage, targets by kind. Same as GET /api/posture.",
		schema:      noArgs(),
		cap:         auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, _ map[string]any) (any, error) {
			p, err := s.posture(ctx, time.Now().UTC())
			if err != nil {
				return nil, fmt.Errorf("store error")
			}
			return p, nil
		},
	},
	{
		name:        adminToolPrefix + "risk",
		description: "Risk reports: every agent highest score first, or one agent's score with the signals behind it. Same as GET /api/risk and GET /api/agents/{id}/risk.",
		schema:      argsOf(map[string]any{"agent": map[string]any{"type": "string", "description": "agent name; omit for every agent"}}),
		cap:         auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, args map[string]any) (any, error) {
			if name := argString(args, "agent"); name != "" {
				k, err := s.store.GetAgentKeyByName(ctx, name)
				if err != nil {
					return nil, fmt.Errorf("agent not found")
				}
				rep, err := s.riskReport(ctx, k.Name)
				if err != nil {
					return nil, fmt.Errorf("audit log unavailable; no score")
				}
				return rep, nil
			}
			reps, err := s.riskReports(ctx)
			if err != nil {
				return nil, fmt.Errorf("audit log unavailable; no score")
			}
			return reps, nil
		},
	},
	// The server's findings and who holds the most privilege (PAMv2's Phase
	// 13), read-only, as GET /api/analytics/risk and GET /api/access/ranking
	// answer them: the one engine scores people and agents, and one ranking
	// lists both.
	{
		name:        adminToolPrefix + "findings",
		description: "The one risk engine's findings, people's and agents', highest score first, with their review standing; filtered by actor, signal, theme, ATT&CK technique or tactic, NIST control, review standing and minimum level. Same as GET /api/analytics/risk on the server.",
		schema: argsOf(map[string]any{
			"actor":     map[string]any{"type": "string", "description": "one actor"},
			"signal":    map[string]any{"type": "string", "description": "a signal name, e.g. vault_sweep"},
			"theme":     map[string]any{"type": "string", "description": "risky_behavior, indicator_of_attack or indicator_of_compromise"},
			"technique": map[string]any{"type": "string", "description": "a MITRE ATT&CK technique id, e.g. T1078"},
			"tactic":    map[string]any{"type": "string", "description": "a MITRE ATT&CK tactic id, e.g. TA0006"},
			"nist":      map[string]any{"type": "string", "description": "a NIST SP 800-53 control, e.g. AC-2"},
			"review":    map[string]any{"type": "string", "description": "expected, investigating, confirmed or none"},
			"min_level": map[string]any{"type": "string", "description": "medium, high or critical"},
		}),
		cap: auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, args map[string]any) (any, error) {
			if s.opts.ServerInsights == nil {
				return nil, fmt.Errorf("the server's findings are read in pam-server")
			}
			q := url.Values{}
			for _, k := range []string{"actor", "signal", "theme", "technique", "tactic", "nist", "review", "min_level"} {
				if v := argString(args, k); v != "" {
					q.Set(k, v)
				}
			}
			return s.opts.ServerInsights.Findings(ctx, q)
		},
	},
	{
		name:        adminToolPrefix + "privilege_ranking",
		description: "Who holds the most privilege, people and AI agents ranked together: administrative capabilities, critical targets, secrets they could take out, targets, standing and just-in-time reach, each traced to the grant, membership or bypass behind it. Same as GET /api/access/ranking on the server.",
		schema:      argsOf(map[string]any{"limit": map[string]any{"type": "integer", "description": "how many, 1 to 500; default 50"}}),
		cap:         auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, args map[string]any) (any, error) {
			if s.opts.ServerInsights == nil {
				return nil, fmt.Errorf("who holds the most privilege is read in pam-server")
			}
			limit := 0
			if n, ok := args["limit"].(float64); ok {
				limit = int(n)
			}
			return s.opts.ServerInsights.Ranking(ctx, limit)
		},
	},
	{
		name: adminToolPrefix + "activity",
		description: "What each agent did in a period (default: the review period up to now), from the record: per person behind its sessions, target, tool, rule and outcome, with counts and the last use; " +
			"the tools it may call and did not, and its privilege class (highest, high, undetermined, low). Same as GET /api/activity.",
		schema: argsOf(map[string]any{
			"since": map[string]any{"type": "string", "description": "RFC 3339 start; default the review period before until"},
			"until": map[string]any{"type": "string", "description": "RFC 3339 end; default now"},
		}),
		cap: auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, args map[string]any) (any, error) {
			since, until, err := s.periodOf(argString(args, "since"), argString(args, "until"))
			if err != nil {
				return nil, err
			}
			m, err := s.activityMap(ctx, since, until)
			if errors.Is(err, errActivityTooLarge) {
				return nil, err
			}
			if err != nil {
				return nil, fmt.Errorf("audit log unavailable")
			}
			return s.activityView(ctx, m)
		},
	},
	{
		name: adminToolPrefix + "lineage",
		description: "One agent read whole, as of now, with what it did in a period (default: the review period up to now): who it is and how it signs in; who answers for it, who created it and each change of owner; " +
			"the people its calls ran for and its delegations; each target it may reach, why, and the credentials there by id, account and kind, never a secret; what it did, and the grants and credentials it did not use, as candidates for removal; " +
			"its risk score and the findings that name it. Same as GET /api/agents/{id}/lineage.",
		schema: func() map[string]any {
			m := argsOf(map[string]any{
				"agent": map[string]any{"type": "string", "description": "agent name"},
				"since": map[string]any{"type": "string", "description": "RFC 3339 start; default the review period before until"},
				"until": map[string]any{"type": "string", "description": "RFC 3339 end; default now"},
			})
			m["required"] = []string{"agent"}
			return m
		}(),
		cap: auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, p *auth.Principal, args map[string]any) (any, error) {
			since, until, err := s.periodOf(argString(args, "since"), argString(args, "until"))
			if err != nil {
				return nil, err
			}
			k, err := s.store.GetAgentKeyByName(ctx, argString(args, "agent"))
			if err != nil {
				return nil, fmt.Errorf("agent not found")
			}
			l, err := s.readLineage(ctx, p, k, since, until)
			if errors.Is(err, errActivityTooLarge) {
				return nil, err
			}
			if err != nil {
				return nil, fmt.Errorf("audit log unavailable; no lineage")
			}
			return l, nil
		},
	},
	{
		name:        adminToolPrefix + "reviews",
		description: "The open access-review findings (idle agents, orphans, keys without expiry, unused and standing grants, old credentials, unreachable targets, policy rules nothing matched, tools an agent may call and did not) with evidence and the suggested action. Same as GET /api/reviews.",
		schema:      noArgs(),
		cap:         auth.CapReadAudit,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, _ map[string]any) (any, error) {
			open, certified, err := s.reviewFindings(ctx, time.Now())
			if err != nil {
				return nil, fmt.Errorf("store error")
			}
			return map[string]any{
				"findings":  open,
				"certified": len(certified),
				"idle_days": int(s.reviewIdle().Hours() / 24),
				"cred_days": int(s.reviewCredAge().Hours() / 24),
			}, nil
		},
	},
	{
		name:        adminToolPrefix + "killswitch",
		description: "The cluster-wide kill switch state: engaged or not, by whom, when, why. Same as GET /api/killswitch.",
		schema:      noArgs(),
		cap:         auth.CapReadInventory,
		run: func(ctx context.Context, s *Server, _ *auth.Principal, _ map[string]any) (any, error) {
			st, err := s.readKillState(ctx)
			if err != nil {
				return nil, fmt.Errorf("store error")
			}
			return st, nil
		},
	},
}
