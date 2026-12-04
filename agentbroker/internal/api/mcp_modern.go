package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// The front door is dual-era (Phase 55). A request of MCP 2026-07-28 carries
// its protocol version and the client's capabilities in params._meta, sends
// no initialize and holds no session: it is served on its own, by the rules
// of that revision, here. An initialize, a batch, and every request without
// a modern _meta are served as before, by the session rules of the earlier
// revisions. Both doors, /mcp and /admin/mcp, are the same.

// originGuard refuses a request whose Origin header is present and not
// allowed, before anything else is read: a page a browser loaded from
// elsewhere must not drive the door from inside the network (DNS rebinding).
// An agent sends no Origin. Every revision of the transport asks for this.
func (s *Server) originGuard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origins := r.Header.Values("Origin")
		if len(origins) == 0 {
			next(w, r)
			return
		}
		if len(origins) == 1 {
			if o, err := mcp.NormalizeOrigin(origins[0]); err == nil {
				for _, allowed := range s.opts.AllowedOrigins {
					if o == allowed {
						next(w, r)
						return
					}
				}
			}
		}
		s.log.Warn("mcp request from a browser origin that is not allowed", "origin", truncate(origins[0], 128), "ip", s.clientIP(r))
		writeJSON(w, http.StatusForbidden, mcp.Response{JSONRPC: "2.0", ID: json.RawMessage("null"),
			Error: mcp.Errorf(mcp.CodeInvalidRequest, "Origin not allowed: PAM_MCP_ALLOWED_ORIGINS does not list it")})
	}
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// modernRequest reports whether a request is of the modern revision: one
// message, not initialize, whose _meta names a version other than the earlier
// ones (this revision, or one it does not know and refuses), or whose version
// header names this revision. A dual-era server serves initialize by the
// earlier rules whatever else the request says, and so is a request whose
// _meta names an earlier revision: its session rules apply.
func modernRequest(r *http.Request, body []byte) (mcp.Request, mcp.RequestMeta, bool) {
	if mcp.IsBatch(body) {
		return mcp.Request{}, mcp.RequestMeta{}, false
	}
	req, meta, modern := mcp.ParseModern(body)
	if req.Method == "initialize" {
		return req, meta, false
	}
	modern = modern && !mcp.IsSupported(meta.Version)
	if r.Header.Get(mcp.HeaderProtocolVersion) == mcp.Modern {
		modern = true // in the modern form, or missing what that form requires
	}
	return req, meta, modern
}

// serveModern answers one modern request at either door: the revision's
// checks, then the door's own (before, which answers when it refuses), then
// its method table, each result in the revision's form. Errors the revision
// defines are a 400, a method it does not know a 404; an error a method
// answers comes back as JSON-RPC does, with a 200.
func (s *Server) serveModern(w http.ResponseWriter, r *http.Request, body []byte, req mcp.Request, meta mcp.RequestMeta, before func() bool, methods mcp.Dispatcher, serverInfo map[string]any) {
	if !json.Valid(body) {
		writeJSON(w, http.StatusBadRequest, mcp.Response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: mcp.Errorf(mcp.CodeParse, "parse error")})
		return
	}
	if req.IsNotification() {
		// Nothing a client of this revision notifies is acted on here; one in
		// the revision's form is accepted, as the transport allows.
		if r.Header.Get(mcp.HeaderProtocolVersion) != mcp.Modern {
			writeJSON(w, http.StatusBadRequest, mcp.Response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: mcp.UnsupportedVersion(r.Header.Get(mcp.HeaderProtocolVersion))})
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if e := mcp.CheckModern(r.Header, req, meta); e != nil {
		writeJSON(w, http.StatusBadRequest, mcp.Response{JSONRPC: "2.0", ID: req.ID, Error: e})
		return
	}
	if before != nil && before() {
		return
	}
	resp, _ := methods.Handle(r.Context(), body)
	status := http.StatusOK
	switch {
	case resp.Error == nil:
		resp.Result = mcp.ModernResult(resp.Result, serverInfo)
	case resp.Error.Code == mcp.CodeMethodNotFound:
		status = http.StatusNotFound
	case mcp.IsModernCode(resp.Error.Code), resp.Error.Code == mcp.CodeParse, resp.Error.Code == mcp.CodeInvalidRequest:
		status = http.StatusBadRequest
	}
	writeJSON(w, status, resp)
}

// cacheHints marks a result with the revision's caching fields. Everything
// either door answers depends on who asks (the tools a caller is granted, the
// human the administration surface answers as), so nothing is for a cache
// shared between callers.
func cacheHints(result map[string]any, ttl time.Duration) map[string]any {
	result["ttlMs"] = ttl.Milliseconds()
	result["cacheScope"] = "private"
	return result
}

// discoverTTL is how long a client may keep a server/discover answer: it
// changes only with a new release.
const discoverTTL = 5 * time.Minute

// mcpRun is what a request's calls are recorded under: an earlier-era session,
// or the run of a modern request.
type mcpRun struct {
	// id names the run. A modern request made with a static key has its run
	// resolved, and its idle time renewed, only when a call needs it.
	id func(ctx context.Context) (string, error)
	// client is the client software the caller declared: at initialize, or in
	// this request's _meta.
	client func() string
	// header is a modern request's, whose Mcp-Param headers a call is held to;
	// nil for the earlier era, which has none.
	header http.Header
}

// legacyRun is a session's run: the session id names it.
func (s *Server) legacyRun(id *agentid.Identity, sess *mcp.Session) mcpRun {
	return mcpRun{
		id:     func(context.Context) (string, error) { return sess.ID, nil },
		client: func() string { return s.sessions.Get(sess.ID, id.Subject()).Client() },
	}
}

// modernRunIdle is how long a static key's modern run lasts without a call.
const modernRunIdle = 30 * time.Minute

// modernRunOf names the run a modern request belongs to. It has no session,
// so its run is keyed by the credential it was made with: a delegated bearer's
// delegation, a token's issuer and `jti` (or its digest), each lasting as long
// as the credential; a static key, which does not end, with the client it
// declares, cut after modernRunIdle without a call. The name is a MAC under
// the session key, so every replica names a run alike and nothing outside can.
func (s *Server) modernRunOf(ctx context.Context, subject string, id *agentid.Identity, client string) (string, error) {
	switch {
	case id != nil && id.Delegated():
		return s.sessions.RunName("delegation\n" + strconv.FormatInt(id.Delegation, 10)), nil
	case id != nil && id.Token != "":
		return s.sessions.RunName("token\n" + id.Subject() + "\n" + id.Token), nil
	}
	fresh, err := mcp.NewRunName()
	if err != nil {
		return "", err
	}
	return s.store.TouchModernRun(ctx, s.sessions.RunKey("key\n"+subject+"\n"+client), fresh, time.Now().UTC(), modernRunIdle)
}

// modernAgentRun is a modern agent request's run.
func (s *Server) modernAgentRun(id *agentid.Identity, meta mcp.RequestMeta, h http.Header) mcpRun {
	return mcpRun{
		id:     func(ctx context.Context) (string, error) { return s.modernRunOf(ctx, id.Subject(), id, meta.Client) },
		client: func() string { return meta.Client },
		header: h,
	}
}

// paramHeaderRefusal holds a modern tools/call's Mcp-Param headers to its
// arguments, under the schema of the tool as this caller is shown it. A tool
// the caller is not shown has no schema here: the call is refused further on
// as it always is, and its headers reveal nothing about the tool.
func (s *Server) paramHeaderRefusal(ctx context.Context, id *agentid.Identity, name string, args map[string]any, h http.Header) *mcp.Error {
	tools, err := s.listedTools(ctx, id)
	if err != nil {
		s.log.Error("tool listing failed", "agent", id.AgentName, "err", err)
		return mcp.Errorf(mcp.CodeInternal, "tool inventory unavailable")
	}
	for _, t := range tools {
		if t["name"] == name {
			raw, _ := json.Marshal(t["inputSchema"])
			return mcp.CheckParamHeaders(h, raw, args)
		}
	}
	return nil
}

// SweepModernRuns forgets the static keys' modern runs idle past their cut;
// main's minute ticker calls it on every replica. The trail is not written:
// a run's rows are its record, and the table only remembers which run a key
// is in.
func SweepModernRuns(ctx context.Context, st store.Store, now time.Time) (int, error) {
	return st.SweepModernRuns(ctx, now.Add(-modernRunIdle))
}

// runView is a run as the REST API and the administration surface list it:
// its summary, the era of the protocol it was made in ("legacy" for an MCP
// session, "modern" for a run keyed by a credential), and its stop, if a
// human stopped it (Phase 57).
type runView struct {
	store.RunSummary
	Era  string            `json:"era"`
	Stop *store.StoppedRun `json:"stopped,omitempty"`
}

func runViews(runs []store.RunSummary, stopped map[string]store.StoppedRun) []runView {
	out := make([]runView, 0, len(runs))
	for _, r := range runs {
		v := runView{RunSummary: r, Era: "legacy"}
		if mcp.IsModernRun(r.SessionID) {
			v.Era = "modern"
		}
		if st, ok := stopped[r.SessionID]; ok {
			v.Stop = &st
		}
		out = append(out, v)
	}
	return out
}
