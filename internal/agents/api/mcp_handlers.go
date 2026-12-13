package api

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/clientcert"
	"io"
	"net/http"
	"strings"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/mcp"
	"github.com/morandeirachema/pamv2/internal/agents/policy"
)

// mcpRoutes is the agent front door: the Streamable HTTP transport at /mcp.
func (s *Server) mcpRoutes(m *http.ServeMux) {
	// Every request passes the Origin check first (Phase 55).
	m.HandleFunc("POST /mcp", s.originGuard(s.agentAuth(s.serveMCP)))
	m.HandleFunc("DELETE /mcp", s.originGuard(s.agentAuth(s.closeMCP)))
	// No server-initiated stream is offered; every revision allows a 405 here.
	m.HandleFunc("GET /mcp", s.originGuard(s.agentAuth(func(w http.ResponseWriter, _ *http.Request, _ *agentid.Identity) {
		w.Header().Set("Allow", "POST, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "this server does not open server-initiated streams")
	})))
}

type agentHandler func(w http.ResponseWriter, r *http.Request, id *agentid.Identity)

// agentAuth verifies `Authorization: Bearer <agent key>` into an Identity. A
// failure is an opaque 401: unknown, disabled and expired keys are the same.
// unaccountableOwner names the first person an agent acts for who can no
// longer act (auth.Resolver.Accountable): its key's owner and, for a
// delegated bearer, every owner in the chain. "" when all can.
func (s *Server) unaccountableOwner(ctx context.Context, id *agentid.Identity) (string, error) {
	seen := map[string]bool{}
	for _, o := range append([]string{id.OnBehalfOf}, id.Owners...) {
		if o == "" || seen[strings.ToLower(o)] {
			continue
		}
		seen[strings.ToLower(o)] = true
		ok, err := s.resolver.Accountable(ctx, o)
		if err != nil {
			return "", err
		}
		if !ok {
			return o, nil
		}
	}
	return "", nil
}

// offboardForOwner suspends the agent key a refused identity holds, audited
// once as a deletion here suspends an owner's agents: after it the key does
// not verify, so a retrying agent writes nothing more.
func (s *Server) offboardForOwner(ctx context.Context, id *agentid.Identity, owner string) {
	s.log.Warn("agent refused: a person it acts for can no longer act", "agent", id.AgentName, "owner", owner)
	if id.KeyID == 0 {
		s.audit(ctx, id.AgentName, "auth.denied", "reason:owner-not-accountable owner:"+owner)
		return
	}
	if err := s.store.SetAgentKeyDisabled(ctx, id.KeyID, true); err != nil {
		s.log.Error("owner offboarding: suspending agent failed", "agent", id.AgentName, "err", err)
		s.audit(ctx, id.AgentName, "auth.denied", "reason:owner-not-accountable owner:"+owner)
		return
	}
	s.audit(ctx, "system", "agent.disable", fmt.Sprintf("agent:%s id:%d reason:owner-not-accountable owner:%s", id.AgentName, id.KeyID, owner))
	s.alert(ctx, "agent.disable", "system", fmt.Sprintf("agent %s suspended: owner %s can no longer act", id.AgentName, owner))
}

func (s *Server) agentAuth(next agentHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		if s.opts.AuthFailures.Exceeded(ip) {
			writeError(w, http.StatusTooManyRequests, "too many failed authentications; slow down")
			return
		}
		// A credential arrives as a bearer, or, when it is bound to a key,
		// as DPoP with a proof beside it (Phase 65).
		scheme, credential := credentialOf(r.Header.Get("Authorization"))
		// No credential in a header: an X.509-SVID presented at the
		// handshake (PAMv2's Phase 19), which the handshake proved.
		if scheme == "" && s.opts.AgentCerts != nil {
			if chain, _ := clientcert.FromRequest(r, s.opts.ClientCertHeader, s.opts.TrustedProxyHops > 0); len(chain) > 0 {
				id, err := s.opts.AgentCerts(r.Context(), chain)
				if err != nil {
					s.opts.AuthFailures.Allow(ip)
					w.Header().Set("WWW-Authenticate", s.bearerChallenge(`error="invalid_token"`))
					writeError(w, http.StatusUnauthorized, "unauthorized")
					return
				}
				s.serveAgent(w, r, id, next)
				return
			}
		}
		if scheme == "" {
			s.opts.AuthFailures.Allow(ip)
			// The challenge names the resource metadata when OAuth is configured
			// (Phase 28); the body stays opaque either way.
			w.Header().Set("WWW-Authenticate", s.bearerChallenge())
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		id, err := s.agents.Verify(r.Context(), credential)
		if err != nil {
			s.opts.AuthFailures.Allow(ip) // counts the failure (gap G5)
			w.Header().Set("WWW-Authenticate", s.bearerChallenge(`error="invalid_token"`))
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		// The credential is good. If it is bound to a key, so must the
		// request be: the answer to a copy without the key is the same
		// opaque 401 a bad credential gets, and the trail says why.
		why, err := s.proven(r, id, scheme, credential)
		if err != nil {
			s.log.Error("proof replay state unavailable; refusing request", "agent", id.AgentName, "err", err)
			writeError(w, http.StatusServiceUnavailable, "proof state unavailable")
			return
		}
		if why != "" {
			s.opts.AuthFailures.Allow(ip)
			s.log.Warn("proof of possession refused", "agent", id.AgentName, "ip", ip, "reason", why)
			s.proofRefused(r.Context(), id, ip, why)
			w.Header().Set("WWW-Authenticate", s.bearerChallenge(`error="invalid_token"`))
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		s.serveAgent(w, r, id, next)
	}
}

// serveAgent serves an authenticated agent, while the people it acts for
// can act.
func (s *Server) serveAgent(w http.ResponseWriter, r *http.Request, id *agentid.Identity, next agentHandler) {
	{
		// An agent acts only while the people it acts for can (PAMv2's Phase
		// 4): an owner the server deleted, deactivated or locked takes the
		// agent with them, as a deletion here always did.
		switch owner, err := s.unaccountableOwner(r.Context(), id); {
		case err != nil:
			s.log.Error("people unavailable; refusing agent", "agent", id.AgentName, "err", err)
			writeError(w, http.StatusServiceUnavailable, "people unavailable")
			return
		case owner != "":
			s.offboardForOwner(r.Context(), id, owner)
			w.Header().Set("WWW-Authenticate", s.bearerChallenge(`error="invalid_token"`))
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r.WithContext(withAgent(r.Context(), id)), id)
	}
}

// serveMCP handles POST /mcp. The flow per request: bound the body; a request
// of the modern revision is served on its own (Phase 55, serveModern);
// otherwise check the protocol-version header; `initialize` opens a session,
// every other request must present the Mcp-Session-Id of a session THIS
// identity opened (a leaked id is useless to anyone else); dispatch; answer as
// application/json.
func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request, id *agentid.Identity) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large or unreadable")
		return
	}
	if req, meta, modern := modernRequest(r, body); modern {
		// Every request authenticates on its own and holds no session: what
		// rode the session (the subject it was bound to, the client recorded
		// at initialize) is this request's. The scope check and the tool
		// inventory come before anything is dispatched, as below.
		before := func() bool {
			if s.scopeRefusal(w, r, id, body) {
				return true
			}
			if err := s.syncUpstreamTools(r.Context()); err != nil {
				s.log.Error("upstream tool sync failed; refusing request", "err", err)
				writeError(w, http.StatusServiceUnavailable, "tool inventory unavailable")
				return true
			}
			return false
		}
		s.serveModern(w, r, body, req, meta, before, s.modernDispatcher(id, s.modernAgentRun(id, meta, r.Header), meta.DeclaresExtension(mcp.ExtensionTasks), meta.ElicitsURL()), s.agentServerInfo())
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
	// A scoped token (Phase 28) is held to its scopes before a session is
	// opened or anything is dispatched: a refusal here mints, chains and counts
	// nothing.
	if s.scopeRefusal(w, r, id, body) {
		return
	}
	var sess *mcp.Session
	if mcp.MethodOf(body) == "initialize" {
		// A live session re-initializing would overwrite the client provenance the
		// run was recorded under. A client that wants a new run drops the header.
		if sid := r.Header.Get("Mcp-Session-Id"); sid != "" && s.sessions.Get(sid, id.Subject()) != nil {
			writeError(w, http.StatusBadRequest, "session already initialized; drop Mcp-Session-Id to start a new run")
			return
		}
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		var req struct {
			Params json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(body, &req)
		_ = json.Unmarshal(req.Params, &p)
		sess = s.sessions.Open(id.Subject(), mcp.Negotiate(p.ProtocolVersion))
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
		// The id is self-authenticating and bound to this identity: any replica
		// verifies it. 404 tells a well-behaved client to re-initialize; a
		// stranger learns nothing about whether the id exists.
		sess = s.sessions.Get(sid, id.Subject())
		if sess == nil {
			writeError(w, http.StatusNotFound, "unknown session; initialize again")
			return
		}
		// The same refusal for an initialize hidden inside a batch, which would
		// otherwise re-initialize the live session the batch runs under (gap G33).
		if mcp.ContainsMethod(body, "initialize") {
			writeError(w, http.StatusBadRequest, "session already initialized; drop Mcp-Session-Id to start a new run")
			return
		}
	}
	// The upstream tool registry follows the store (gaps G2/G3) before any
	// listing or call, so what this replica offers is what every replica offers.
	if err := s.syncUpstreamTools(r.Context()); err != nil {
		s.log.Error("upstream tool sync failed; refusing request", "err", err)
		writeError(w, http.StatusServiceUnavailable, "tool inventory unavailable")
		return
	}
	resp, ok := s.mcpDispatcher(id, sess).HandleBatch(r.Context(), body)
	if !ok {
		w.WriteHeader(http.StatusAccepted) // notification(s): nothing to send
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// closeMCP handles DELETE /mcp. Session ids are stateless (Phase 14), so ending
// a session forgets this replica's cached client provenance; the id expires on
// its own. A client that wants a fresh run simply initializes again.
func (s *Server) closeMCP(w http.ResponseWriter, r *http.Request, id *agentid.Identity) {
	sid := r.Header.Get("Mcp-Session-Id")
	if sess := s.sessions.Get(sid, id.Subject()); sess != nil {
		s.sessions.Close(sid)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeError(w, http.StatusNotFound, "unknown session")
}

func (s *Server) agentServerInfo() map[string]any {
	return map[string]any{"name": "pamvmcp", "version": s.opts.Version}
}

// agentInstructions is what a standard client gives its model beside the tool
// list. It names the two tools (Phase 45).
const agentInstructions = "Every tool call is authorized against policy and audited. A result with status " +
	"pending_approval is waiting for a human approver: call " + policy.ToolCollectResult + " with its resume_token " +
	"to fetch the outcome once it is decided (until then it answers pending_approval again), or " +
	policy.ToolWithdrawCall + " to cancel the call. denied and failed are final."

// modernDispatcher is the method table of a modern request (Phase 55): the
// agent's methods, under the request's run, and server/discover in place of
// initialize. The modern revision has no ping and no initialized notice.
func (s *Server) modernDispatcher(id *agentid.Identity, run mcpRun, tasks, elicitsURL bool) mcp.Dispatcher {
	d := s.agentMethods(id, run)
	// A request that declares the Tasks extension gets a parked call as a
	// task, and one that declares URL elicitation is sent to connect a login
	// it lacks (Phase 66).
	s.taskMethods(d, id, run, tasks)
	if elicitsURL {
		s.elicitMethods(d, id)
	}
	list := d["tools/list"]
	d["tools/list"] = func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
		res, e := list(ctx, params)
		if e != nil {
			return nil, e
		}
		return cacheHints(res.(map[string]any), 0), nil // a grant may change at any time
	}
	d["server/discover"] = func(context.Context, json.RawMessage) (any, *mcp.Error) {
		return cacheHints(map[string]any{
			"supportedVersions": mcp.AllVersions(),
			"capabilities": map[string]any{"tools": map[string]any{"listChanged": false},
				"extensions": map[string]any{mcp.ExtensionTasks: map[string]any{}}},
			"instructions": agentInstructions,
		}, discoverTTL), nil
	}
	return d
}

// mcpDispatcher is the JSON-RPC method table bound to one authenticated agent
// and its session: the agent's methods, and the earlier era's lifecycle.
func (s *Server) mcpDispatcher(id *agentid.Identity, sess *mcp.Session) mcp.Dispatcher {
	d := s.agentMethods(id, s.legacyRun(id, sess))
	d["initialize"] = func(_ context.Context, params json.RawMessage) (any, *mcp.Error) {
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		}
		_ = json.Unmarshal(params, &p) // a malformed initialize negotiates as an empty one
		// The client's self-description is provenance for the trail: recorded
		// as declared, never checked, never consulted for a decision.
		if p.ClientInfo.Name != "" {
			s.sessions.SetClient(sess.ID, strings.TrimSuffix(p.ClientInfo.Name+"/"+p.ClientInfo.Version, "/"))
		}
		return map[string]any{
			"protocolVersion": sess.Version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      s.agentServerInfo(),
			"instructions":    agentInstructions,
		}, nil
	}
	d["notifications/initialized"] = func(context.Context, json.RawMessage) (any, *mcp.Error) { return nil, nil }
	d["ping"] = func(context.Context, json.RawMessage) (any, *mcp.Error) { return map[string]any{}, nil }
	return d
}

// agentMethods are the methods of both eras, bound to one authenticated agent
// and the run its calls are recorded under.
func (s *Server) agentMethods(id *agentid.Identity, run mcpRun) mcp.Dispatcher {
	return mcp.Dispatcher{
		"tools/list": func(ctx context.Context, _ json.RawMessage) (any, *mcp.Error) {
			tools, err := s.listedTools(ctx, id)
			if err != nil {
				s.log.Error("tool listing failed", "agent", id.AgentName, "err", err)
				return nil, mcp.Errorf(mcp.CodeInternal, "tool inventory unavailable")
			}
			return map[string]any{"tools": tools}, nil
		},
		"tools/call": func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
				return nil, mcp.Errorf(mcp.CodeInvalidParams, "tools/call requires a name")
			}
			if p.Arguments == nil {
				p.Arguments = map[string]any{}
			}
			// collect_result and withdraw_call are answered here and never enter the
			// broker's loop (Phase 45): their argument is a bearer, and they need no
			// rule. See tool_parked.go.
			if policy.ReservedTool(p.Name) {
				// A poll is a call of the run it is made in (gap G69): a
				// modern run, which idles out, must not while its agent waits
				// on a human, or the plan it waits for is stranded in it.
				if _, err := run.id(ctx); err != nil {
					s.log.Warn("run not renewed by a poll", "agent", id.AgentName, "err", err)
				}
				return s.answerParked(ctx, id, p.Name, p.Arguments), nil
			}
			// A modern request's Mcp-Param headers must say what its arguments
			// say (Phase 55), before anything is counted or decided.
			if run.header != nil {
				if e := s.paramHeaderRefusal(ctx, id, p.Name, p.Arguments, run.header); e != nil {
					return nil, e
				}
			}
			// Volume controls first: a limited agent costs the broker nothing.
			if refusal := s.volumeRefusal(ctx, id, p.Name); refusal != nil {
				s.riskAfter(ctx, id.AgentName, refusal.Status) // Phase 24: a refusal is a signal
				return toolResult(*refusal), nil
			}
			// The run the call is recorded under: the session, or the modern
			// request's run, keyed by its credential (Phase 55). A call whose run
			// cannot be named is not made: its record could not say which run.
			runID, err := run.id(ctx)
			if err != nil {
				s.log.Error("run unavailable; refusing call", "agent", id.AgentName, "err", err)
				return nil, mcp.Errorf(mcp.CodeInternal, "run unavailable; call refused")
			}
			call := broker.Call{SessionID: runID, Client: run.client(), Tool: p.Name, Args: p.Arguments}
			out := s.opts.Broker.ProcessCall(ctx, id, call)
			s.audit(ctx, id.AgentName, broker.ActionOf(out), callDetail(id, call, out)+" via:mcp")
			s.alertOutcome(ctx, id, out)
			// An operator's stop, the kill switch or a disabled target, is not the
			// agent's risk (gap G41, Phase 46).
			if !broker.IsOperatorStop(out) {
				s.riskAfter(ctx, id.AgentName, out.Status) // Phase 24: denied or failed is a signal
			}
			return toolResult(out), nil
		},
		// broker/withdraw cancels the caller's own parked call by its resume token
		// (gap G23). A PAMvMCP extension method; the withdraw_call tool is the
		// same operation for a client that can only call tools (Phase 45).
		"broker/withdraw": func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
			var p struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(params, &p); err != nil || p.Token == "" {
				return nil, mcp.Errorf(mcp.CodeInvalidParams, "broker/withdraw requires a token")
			}
			out, ok := s.withdrawParked(ctx, id, p.Token)
			if !ok {
				return nil, mcp.Errorf(mcp.CodeInvalidParams, "no parked call of yours matches that token")
			}
			return toolResult(out), nil
		},
		// broker/resume collects a parked call's outcome with its single-use token.
		// A PAMvMCP extension method; the collect_result tool is the same
		// operation for a client that can only call tools (Phase 45).
		"broker/resume": func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
			var p struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(params, &p); err != nil || p.Token == "" {
				return nil, mcp.Errorf(mcp.CodeInvalidParams, "broker/resume requires a token")
			}
			out, ok := s.collectParked(ctx, id, p.Token)
			if !ok {
				return nil, mcp.Errorf(mcp.CodeInvalidParams, "invalid, expired or already-used resume token")
			}
			return toolResult(out), nil
		},
	}
}

// callDetail is the primary-trail detail for a brokered call. Untrusted values
// go through broker.Field so they cannot forge a key:value pair.
func callDetail(id *agentid.Identity, c broker.Call, out broker.Outcome) string {
	d := fmt.Sprintf("tool:%s call:%s status:%s owner:%s", broker.Field(c.Tool, 64), out.CallID, out.Status, broker.Field(id.OnBehalfOf, 64))
	if out.RuleID != "" {
		d += " rule:" + broker.Field(out.RuleID, 64)
	}
	if out.Plan != "" {
		d += " plan:" + broker.Field(out.Plan, 64) // Phase 58: the step of an approved plan
	}
	// The record's reason: what the agent was told, except for a call a
	// disabled target stopped, where the row names the stop (Phase 46).
	if reason := broker.RecordReason(out); reason != "" {
		d += " reason:" + broker.Field(reason, 160)
	}
	if c.SessionID != "" {
		d += " session:" + broker.Field(c.SessionID, 64)
	}
	if c.Client != "" {
		d += " client:" + broker.Field(c.Client, 64)
	}
	if chain := id.Chain(); chain != "" {
		d += " actor_chain:" + chain // Phase 31: server-built from validated names
	}
	return d
}

// toolResult renders an outcome as a tools/call result: the outcome as a text
// block plus structured content, with isError true when the tool did not do the
// thing. A DENIAL counts: a client that trusts the flag would otherwise read a
// refusal as a successful call that returned some text. pending_approval is
// deliberately NOT an error — the call is waiting for a human — and it says
// what to call next (Phase 45).
func toolResult(out broker.Outcome) map[string]any {
	if out.Status == broker.StatusPendingApproval {
		out.Next = pendingNext
	}
	raw, _ := json.Marshal(out)
	return map[string]any{
		"content":           []map[string]any{{"type": "text", "text": string(raw)}},
		"structuredContent": out,
		"isError":           out.Status == broker.StatusFailed || out.Status == broker.StatusDenied,
	}
}
