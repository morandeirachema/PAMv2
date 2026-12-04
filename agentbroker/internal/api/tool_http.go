package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/httpexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// httpCallTool makes one HTTP request to a granted http target with the
// vaulted credential injected just in time (Phase 33). The order inside
// Execute is the same argument as ssh_exec's: grant → allow list → credential
// → decrypt → send. The request's shape (method, path, query, body) is checked
// before policy (CheckArgs), so nobody approves a request that cannot be sent;
// the allow list needs the target and is checked here, at execution, so an
// approved call is held to the list in force when it runs.
type httpCallTool struct{ s *Server }

func (t *httpCallTool) Name() string { return "http_call" }
func (t *httpCallTool) Description() string {
	return "Make one HTTP request to a granted http target: method (GET, HEAD, POST, PUT, PATCH, DELETE), an absolute path " +
		"the target's allow list names, optional query (a=1&b=2), body and content_type. Path and query are taken only in " +
		"canonical form (percent-escapes upper-case and only where needed, query keys sorted); a refusal names it. PAMvMCP injects the vaulted " +
		"credential; the agent receives status, a few headers, body (JSON decoded) and truncated, never the credential. " +
		"Redirects are returned, not followed."
}
func (t *httpCallTool) InputSchema() map[string]string {
	return map[string]string{"target": "string", "method": "string", "path": "string", "query": "string?", "body": "string?", "content_type": "string?"}
}
func (t *httpCallTool) Capability() auth.Capability { return auth.CapCallTool }

func httpRequestOf(args broker.Args) httpexec.Request {
	var r httpexec.Request
	r.Method, _ = args["method"].(string)
	r.Path, _ = args["path"].(string)
	r.Query, _ = args["query"].(string)
	r.Body, _ = args["body"].(string)
	r.ContentType, _ = args["content_type"].(string)
	return r
}

// CheckArgs refuses a malformed request before policy (broker.ArgChecker): a
// method outside the set, a path that is not a plain absolute path (`..`,
// `//host`, an encoded slash, `@`, a query or fragment smuggled in), a path or
// query not in the canonical form that is sent (so policy matched what runs),
// a query that does not parse, a body on a GET.
func (t *httpCallTool) CheckArgs(args broker.Args) error {
	return httpexec.CheckShape(httpRequestOf(args))
}

func (t *httpCallTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	name, _ := args["target"].(string)
	req := httpRequestOf(args)

	target, err := t.s.grantedTarget(ctx, p.Name, name)
	if err != nil {
		return broker.Result{}, err
	}
	if target.Kind != store.TargetKindHTTP {
		return broker.Result{}, fmt.Errorf("target %s is not an http target", target.Name)
	}
	base, err := httpexec.ValidateBase(target.URL, t.s.opts.HTTP.AllowHTTP)
	if err != nil {
		return broker.Result{}, fmt.Errorf("target %s: %w", target.Name, err)
	}
	rules, err := httpexec.ParseAllow(target.Allow)
	if err != nil {
		return broker.Result{}, fmt.Errorf("target %s allow list: %w", target.Name, err)
	}
	// The allow list runs BEFORE the credential is opened, and a refusal is
	// audited and alerted like a blocked command: the agent reached for
	// something its boundary does not name.
	prep, err := httpexec.Prepare(base, rules, req)
	if err != nil {
		t.s.audit(ctx, p.Name, store.ActionHTTPBlocked, fmt.Sprintf("target:%s tool:http_call method:%s path:%s reason:%s",
			broker.Field(target.Name, 64), broker.Field(req.Method, 8), broker.Field(req.Path, 160), broker.Field(err.Error(), 120)))
		t.s.alert(ctx, store.ActionHTTPBlocked, p.Name, fmt.Sprintf("agent %s on %s: %s %s", p.Name, target.Name, broker.Field(req.Method, 8), broker.Field(req.Path, 160)))
		if errors.Is(err, httpexec.ErrNotAllowed) {
			return broker.Result{}, errors.New("request blocked: not in the target's allow list")
		}
		return broker.Result{}, err
	}
	res, key, login, err := t.send(ctx, target, prep)
	if err == nil && key != "" && res.Status == http.StatusUnauthorized {
		// The API no longer honours a token it issued: forget it and try once
		// with a fresh one, as the gateway does (Phase 27).
		t.s.minter.Forget(key)
		t.s.audit(ctx, p.Name, store.ActionUpstreamTokenRefreshed, fmt.Sprintf("target:%s tool:http_call", target.Name))
		res, _, login, err = t.send(ctx, target, prep)
	}
	if err != nil && errors.Is(err, errTokenMint) {
		t.s.audit(ctx, p.Name, store.ActionUpstreamTokenFailed, fmt.Sprintf("target:%s tool:http_call reason:%s", target.Name, broker.Field(err.Error(), 160)))
	}
	if err != nil {
		return broker.Result{}, err
	}
	data := map[string]any{
		"target": target.Name, "method": prep.Method, "path": prep.URL.EscapedPath(), "status": res.Status,
		"headers": res.Headers, "body": res.Body, "bytes": res.Bytes, "truncated": res.Truncated,
	}
	if prep.URL.RawQuery != "" {
		data["query"] = prep.URL.RawQuery
	}
	if res.BodyOmitted != "" {
		data["body_omitted"] = res.BodyOmitted
	}
	if login > 0 && res.Status == http.StatusForbidden {
		// The API says the login lacks a scope (Phase 56): recorded on the
		// login, and the agent is told who must connect it again.
		if scope, ok := mcp.InsufficientScope(res.Challenges); ok {
			data["scope_challenge"] = scope
			data["note"] = t.s.scopeChallenged(ctx, p.Name, target, login, scope).Error()
		}
	}
	return broker.Result{Data: data}, nil
}

// send is one attempt: open the credential into a header, send, and return the
// mint key when the bearer was minted for it, so Execute can forget it on a 401,
// and the login it came from, if any (Phase 56).
// The plaintext lives only in the header map, inside this call.
func (t *httpCallTool) send(ctx context.Context, target *store.Target, prep *httpexec.Prepared) (httpexec.Result, string, int64, error) {
	res, key, err := t.sendOnce(ctx, target, prep)
	return res, key.mint, key.login, err
}

type sentWith struct {
	mint  string
	login int64
}

func (t *httpCallTool) sendOnce(ctx context.Context, target *store.Target, prep *httpexec.Prepared) (httpexec.Result, sentWith, error) {
	hdr, red, err := t.s.injectedHeader(ctx, target)
	var key sentWith
	if red != nil {
		key = sentWith{mint: red.mintKey, login: red.loginID}
	}
	if err != nil {
		return httpexec.Result{}, key, fmt.Errorf("target %s: %w", target.Name, err)
	}
	if len(hdr) == 0 {
		return httpexec.Result{}, key, errors.New("target has no bearer, header, oauth_client or oauth_login credential")
	}
	res, err := t.s.opts.HTTP.Do(ctx, prep, hdr)
	if err != nil {
		return httpexec.Result{}, key, fmt.Errorf("target %s: %w", target.Name, red.err(err))
	}
	return res, key, nil
}
