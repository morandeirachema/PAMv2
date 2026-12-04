package api_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// lateStore lets the JWT verifier be built before the harness has made its
// store (the verifier is only consulted once requests flow).
type lateStore struct{ st store.Store }

func (l *lateStore) GetAgentKeyByBinding(ctx context.Context, iss, actorIss, sub string) (*store.AgentKey, error) {
	return l.st.GetAgentKeyByBinding(ctx, iss, actorIss, sub)
}
func (l *lateStore) TouchAgentKey(ctx context.Context, id int64, at time.Time) error {
	return l.st.TouchAgentKey(ctx, id, at)
}
func (l *lateStore) GetSubjectSignal(ctx context.Context, iss, sub string) (*store.SubjectSignal, error) {
	return l.st.GetSubjectSignal(ctx, iss, sub)
}

// Phase 26: a workload authenticates with a token from a trusted issuer; the
// (issuer, subject) pair resolves to a bound agent; policy can tell it from a
// static key; every way the token can be wrong is an opaque 401.
func TestWorkloadIdentity(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp"}})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	pol := `
rules:
  - id: attested-only
    tool: list_targets
    when: { caller.identity_kind: jwt }
    effect: allow
  - id: everyone
    tool: list_credentials
    effect: allow
`
	h := newMCPHarnessWith(t, pol, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
	})
	late.st = h.st
	const sub = "system:serviceaccount:agents:deployer"

	// Binding needs a configured issuer and both halves.
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "k8s-bot", "owner": "alice", "identity": map[string]any{"issuer": "https://stranger.example", "subject": sub}}, nil), 400)
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "k8s-bot", "owner": "alice", "identity": map[string]any{"issuer": is.URL}}, nil), 400)
	var created struct {
		Agent map[string]any `json:"agent"`
		Key   string         `json:"key"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "k8s-bot", "owner": "alice", "kind": "custom", "environment": "prod", "identity": map[string]any{"issuer": is.URL, "subject": sub}}, &created), 201)
	if created.Key != "" || created.Agent["issuer"] != is.URL || created.Agent["subject"] != sub || created.Agent["status"] != "active" {
		t.Fatalf("bound agent response: %+v key=%q", created.Agent, created.Key)
	}
	id := int(created.Agent["id"].(float64))
	// One live binding per pair; a bound agent has no key to rotate.
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "k8s-bot-2", "owner": "alice", "identity": map[string]any{"issuer": is.URL, "subject": sub}}, nil), 409)
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/rotate", id), adminKey, nil, nil), 409)
	var tgts []map[string]any
	h.want(h.do("GET", "/api/targets", adminKey, nil, &tgts), 200)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", int(tgts[0]["id"].(float64))), adminKey, map[string]any{"agent": "k8s-bot"}, nil), 201)

	// The token authenticates; the identity kind reaches policy; the trail
	// names the agent as it names a key agent.
	tok := is.Token(t, "ES256", jwtidtest.Claims{Sub: sub})
	resp, _ := h.rpc(tok, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	if resp.StatusCode != 200 {
		t.Fatalf("initialize with a workload token: %d", resp.StatusCode)
	}
	sid := resp.Header.Get("Mcp-Session-Id")
	_, out := h.rpc(tok, sid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	sc := callResult(t, out)
	if sc["status"] != "executed" {
		t.Fatalf("bound agent: %v %v", sc["status"], sc["reason"])
	}
	if !strings.Contains(fmt.Sprint(sc["result"]), "web-01") {
		t.Fatalf("granted target missing: %v", sc["result"])
	}
	// The key agent is refused by the same rule: identity_kind is key.
	bsid := h.initialize(h.botKey)
	_, out = h.rpc(h.botKey, bsid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	if sc := callResult(t, out); sc["status"] != "denied" {
		t.Fatalf("key agent should be denied by the jwt-only rule: %v", sc)
	}
	// A session minted under the token is bound to the row, like a key's.
	resp, _ = h.rpc(h.botKey, sid, "2025-06-18", "ping", nil)
	h.want(resp, 404)

	// Every wrong token is the same opaque 401; so is a key with dots in it.
	for name, bad := range map[string]string{
		"unbound subject": is.Token(t, "RS256", jwtidtest.Claims{Sub: "system:serviceaccount:agents:stranger"}),
		"wrong audience":  is.Token(t, "RS256", jwtidtest.Claims{Sub: sub, Aud: "someone-else"}),
		"expired":         is.Token(t, "EdDSA", jwtidtest.Claims{Sub: sub, Exp: time.Now().Add(-5 * time.Minute)}),
		"unsigned":        is.TokenUnsigned(t, sub),
		"unknown kid":     is.TokenWithKid(t, sub, "nope"),
		"other issuer":    is.Token(t, "RS256", jwtidtest.Claims{Sub: sub, Iss: "https://stranger.example"}),
		"dotted key":      h.botKey + ".x.y",
		"garbage":         "a.b.c",
	} {
		resp, _ := h.rpc(bad, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
		if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") == "" {
			t.Fatalf("%s: %d", name, resp.StatusCode)
		}
	}
	// A disabled bound agent is refused like a disabled key.
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/disable", id), adminKey, nil, nil), 200)
	resp, _ = h.rpc(is.Token(t, "RS256", jwtidtest.Claims{Sub: sub}), "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	h.want(resp, 401)
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/enable", id), adminKey, nil, nil), 200)

	// The record: creation names the binding, the chain names the agent.
	var trail []store.AuditEvent
	h.want(h.do("GET", "/api/audit?limit=200", adminKey, nil, &trail), 200)
	var sawCreate bool
	for _, ev := range trail {
		if ev.Action == "agent.create" && strings.Contains(ev.Detail, "agent:k8s-bot ") {
			sawCreate = strings.Contains(ev.Detail, `identity:jwt issuer:"`+is.URL+`" subject:"`+sub+`"`)
		}
	}
	if !sawCreate {
		t.Fatal("agent.create row does not name the binding")
	}
	var sawChain bool
	for _, ev := range mustChain(t, h) {
		if ev.Actor == "k8s-bot" && ev.Action == "broker.tool_call.executed" {
			sawChain = ev.OnBehalfOf == "alice"
		}
	}
	if !sawChain {
		t.Fatal("chain does not attribute the bound agent's call")
	}
	// evaluate sees the bound agent as jwt too (Phase 20 fidelity).
	var verdict map[string]any
	h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "k8s-bot", "tool": "list_targets", "args": map[string]any{}}, &verdict), 200)
	if verdict["effect"] != "allow" || verdict["rule_id"] != "attested-only" {
		t.Fatalf("evaluate: %v", verdict)
	}
	// So does the replay (gap G44): a candidate that admits keys only flips the
	// bound agent's recorded call from allow to deny, as it would live.
	var sim struct {
		Changes []struct {
			Agent string `json:"agent"`
			From  struct {
				Effect string `json:"effect"`
			} `json:"from"`
			To struct {
				Effect string `json:"effect"`
			} `json:"to"`
		} `json:"changes"`
	}
	cand := "rules:\n  - id: keys-only\n    tool: list_targets\n    when: { caller.identity_kind: key }\n    effect: allow\n"
	h.want(h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": cand}, &sim), 200)
	found := false
	for _, c := range sim.Changes {
		if c.Agent == "k8s-bot" {
			found = true
			if c.From.Effect != "allow" || c.To.Effect != "deny" {
				t.Fatalf("replay judged the bound agent as a key: %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("the bound agent's call is missing from the replay: %+v", sim.Changes)
	}
	// Issuer key rotation: the next token names a new kid and is accepted
	// once the refresh window has passed (the verifier's clock is real here,
	// so prove the refusal before the window and leave the pickup to jwtid's
	// own test, which drives the clock).
	is.Rotate(t)
	resp, _ = h.rpc(is.Token(t, "RS256", jwtidtest.Claims{Sub: sub}), "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	h.want(resp, 401)

	// Without an issuers file, binding is refused outright.
	plain := newMCPHarness(t, pol)
	plain.want(plain.do("POST", "/api/agents", adminKey, map[string]any{"name": "k8s-bot", "owner": "alice", "identity": map[string]any{"issuer": is.URL, "subject": sub}}, nil), 400)
}
