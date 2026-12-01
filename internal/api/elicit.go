package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/morandeirachema/pamvmcp/internal/agentid"
	"github.com/morandeirachema/pamvmcp/internal/broker"
	"github.com/morandeirachema/pamvmcp/internal/mcp"
	"github.com/morandeirachema/pamvmcp/internal/store"
)

// Phase 66 — URL elicitation for a login that is missing. A target that takes
// each user's own login (Phase 48) refuses a call made for a human who has
// not connected one, and the agent could only repeat the refusal to them. A
// client of MCP 2026-07-28 that declared URL-mode elicitation is answered
// with an input request instead: open PAMvMCP's own console and connect it.
//
// The call was made, judged and recorded as it always is, and failed for the
// one reason this answers; only what the client is told changes. The URL is
// the console's and nothing else: it names no user, carries no state and
// opens nothing by itself. There the human signs on with their own
// credential and connects a login only for an account they have proven by
// signing in at the identity provider (Phases 52 and 53), so whoever opens
// the link connects their own account and never the session user's. When the
// client retries, the call is made again from the start: it runs if the login
// is there, and asks again if it is not.
//
// It is used for nothing else. In particular it never carries an approval:
// that would reach the requester's own client.

// elicitLoginKey names the one input request PAMvMCP sends.
const elicitLoginKey = "connect_login"

// consoleURL is where a human connects a login, or "" when PAMvMCP has no
// public https address to send anyone to.
func (s *Server) consoleURL(target string) string {
	u, err := url.Parse(s.opts.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/"
	u.RawQuery = url.Values{"connect": {target}}.Encode()
	u.Fragment = ""
	return u.String()
}

// loginTargetOf is the name of the target a call needs a login on, by the
// tool's own shape: an upstream tool's target, or http_call's argument.
func (s *Server) loginTargetOf(tool string, args map[string]any) string {
	if t, ok := s.opts.Broker.Registry().Get(tool); ok {
		if up, isUp := t.(*upstreamTool); isUp {
			return up.target.Name
		}
	}
	if tool == "http_call" {
		name, _ := args["target"].(string)
		return name
	}
	return ""
}

// elicitMethods makes a modern tools/call answer a missing per-user login
// with a URL to connect it, for a request that declared URL elicitation.
func (s *Server) elicitMethods(d mcp.Dispatcher, id *agentid.Identity) {
	call := d["tools/call"]
	d["tools/call"] = func(ctx context.Context, params json.RawMessage) (any, *mcp.Error) {
		res, e := call(ctx, params)
		if e != nil || id.User == "" {
			return res, e
		}
		m, _ := res.(map[string]any)
		out, ok := m["structuredContent"].(broker.Outcome)
		if !ok || out.Status != broker.StatusFailed {
			return res, nil
		}
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
			Responses map[string]struct {
				Action string `json:"action"`
			} `json:"inputResponses"`
		}
		if json.Unmarshal(params, &p) != nil {
			return res, nil
		}
		target := s.loginTargetOf(p.Name, p.Arguments)
		// The reason is the tool's, which may say whose refusal it relays
		// before it; what it ends with is the refusal itself.
		if target == "" || !strings.HasSuffix(out.Reason, errNoLogin(&store.Target{Name: target}).Error()) {
			return res, nil
		}
		// The human was asked and said no: the refusal stands as it is.
		if a := p.Responses[elicitLoginKey].Action; a == "decline" || a == "cancel" {
			return res, nil
		}
		where := s.consoleURL(target)
		if where == "" {
			return res, nil
		}
		s.audit(ctx, id.AgentName, store.ActionOAuthLoginElicited, fmt.Sprintf("target:%s call:%s tool:%s", target, out.CallID, broker.Field(p.Name, 64)))
		return map[string]any{
			"resultType": mcp.ResultInputRequired,
			"inputRequests": map[string]any{elicitLoginKey: map[string]any{
				"method": "elicitation/create",
				"params": map[string]any{
					"mode":    "url",
					"url":     where,
					"message": fmt.Sprintf("PAMvMCP holds no login of yours on %s. Open the PAMvMCP console, sign on as yourself, prove your sign-in, and connect your login on %s (Work with My Logins). Then retry.", target, target),
				},
			}},
		}, nil
	}
}
