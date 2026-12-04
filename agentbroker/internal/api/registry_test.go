package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
)

// Phase 19: the registry's context reaches policy as caller.agent_kind and
// caller.environment, both read from the store, never from the call.
func TestPolicyReadsAgentContext(t *testing.T) {
	pol := `
rules:
  - id: prod-only
    tool: list_targets
    when: { caller.environment: prod }
    effect: allow
  - id: cursor-anywhere
    tool: list_targets
    when: { caller.agent_kind: cursor }
    effect: allow
`
	h := newMCPHarness(t, pol)
	var prod, stg, cur struct {
		Agent map[string]any `json:"agent"`
		Key   string         `json:"key"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "prod-bot", "owner": "alice", "kind": "claude-code", "environment": "prod", "purpose": "deploys"}, &prod), 201)
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "stg-bot", "owner": "alice", "kind": "claude-code", "environment": "staging"}, &stg), 201)
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "cur-bot", "owner": "alice", "kind": "cursor"}, &cur), 201)
	if prod.Agent["status"] != "active" || prod.Agent["environment"] != "prod" || prod.Agent["purpose"] != "deploys" {
		t.Fatalf("created agent: %v", prod.Agent)
	}
	call := func(key, tool string) string {
		t.Helper()
		sid := h.initialize(key)
		_, out := h.rpc(key, sid, "", "tools/call", map[string]any{"name": tool, "arguments": map[string]any{}})
		return callResult(t, out)["status"].(string)
	}
	if got := call(prod.Key, "list_targets"); got != "executed" {
		t.Fatalf("prod agent on prod-only rule: %s", got)
	}
	if got := call(stg.Key, "list_targets"); got != "denied" {
		t.Fatalf("staging agent admitted by a caller.environment: prod rule: %s", got)
	}
	// No context at all is absent, not empty: a value operator never matches it.
	if got := call(h.botKey, "list_targets"); got != "denied" {
		t.Fatalf("agent without environment admitted: %s", got)
	}
	// The cursor agent has no environment, so only the caller.agent_kind rule
	// admits it; the staging claude-code agent above matched neither.
	if got := call(cur.Key, "list_targets"); got != "executed" {
		t.Fatalf("cursor agent on caller.agent_kind rule: %s", got)
	}
	// A context edit is visible on the agent's very next call: the staging agent
	// is promoted to prod.
	id := int(stg.Agent["id"].(float64))
	var upd map[string]any
	h.want(h.do("PATCH", fmt.Sprintf("/api/agents/%d", id), adminKey, map[string]any{"kind": "claude-code", "environment": "prod", "purpose": "promoted"}, &upd), 200)
	if upd["environment"] != "prod" {
		t.Fatalf("patch: %v", upd)
	}
	if got := call(stg.Key, "list_targets"); got != "executed" {
		t.Fatalf("promoted agent still denied: %s", got)
	}
}

// Invalid context is refused before anything is written.
func TestAgentContextValidated(t *testing.T) {
	h := newHarness(t)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "alice", "role": "approver"}, nil), 201)
	bad := []map[string]any{
		{"name": "a1", "owner": "alice", "kind": "Claude Code"},
		{"name": "a2", "owner": "alice", "environment": "prod_eu"},
		{"name": "a3", "owner": "alice", "purpose": strings.Repeat("x", 257)},
	}
	for _, in := range bad {
		h.want(h.do("POST", "/api/agents", adminKey, in, nil), 400)
	}
	var ag struct {
		Agent map[string]any `json:"agent"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "ok", "owner": "alice", "purpose": strings.Repeat("é", 256)}, &ag), 201)
	id := int(ag.Agent["id"].(float64))
	h.want(h.do("PATCH", fmt.Sprintf("/api/agents/%d", id), adminKey, map[string]any{"kind": "bad kind"}, nil), 400)
	h.want(h.do("PATCH", fmt.Sprintf("/api/agents/%d", id), adminKey, map[string]any{"environment": "x"}, nil), 200)
	h.want(h.do("PATCH", "/api/agents/9999", adminKey, map[string]any{}, nil), 404)
	// Nothing but admins may touch the registry.
	var aud struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "aud", "role": "auditor"}, &aud), 201)
	h.want(h.do("PATCH", fmt.Sprintf("/api/agents/%d", id), aud.Token, map[string]any{}, nil), 403)
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/retire", id), aud.Token, nil, nil), 403)
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/owner", id), aud.Token, map[string]any{"owner": "alice"}, nil), 403)
	var audit []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &audit), 200)
	for _, ev := range audit {
		if ev["action"] == "agent.create" && strings.Contains(ev["detail"].(string), "agent:a1 ") {
			t.Fatal("a refused create left an audit row")
		}
	}
}

// Retirement is terminal and replica-wide: the key is an opaque 401 on the
// other replica, the grants are gone there, the name stays taken, a parked
// call is collected as failed, and nothing can retire it twice.
func TestRetireAgentAcrossReplicas(t *testing.T) {
	srv := sshtest.Start(t, "root", "vaulted-pw")
	a := newMCPHarnessWith(t, approvalPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second} })
	a.broker.WithApproval(a.st, a.vault, time.Hour)
	b := secondReplica(t, a, approvalPolicy)
	b.broker.WithApproval(a.st, a.vault, time.Hour)

	var tgt map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	// bot parks a production command on A, then is retired on B.
	sid := a.initialize(a.botKey)
	_, out := a.rpc(a.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "systemctl restart nginx"}})
	res := callResult(t, out)
	if res["status"] != "pending_approval" {
		t.Fatalf("%v", res)
	}
	token := res["resume_token"].(string)
	// The parked call is still collectable (pending) right before retirement.
	_, out = b.rpc(a.botKey, sid, "", "broker/resume", map[string]any{"token": token})
	if callResult(t, out)["status"] != "pending_approval" {
		t.Fatalf("%v", out)
	}

	var agents []map[string]any
	a.want(a.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	var botID int
	for _, ag := range agents {
		if ag["name"] == "bot" {
			botID = int(ag["id"].(float64))
		}
	}
	var ret map[string]any
	b.want(b.do("POST", fmt.Sprintf("/api/agents/%d/retire", botID), adminKey, nil, &ret), 200)
	if ret["grants_removed"].(float64) != 2 || ret["parked_withdrawn"].(float64) != 1 || ret["agent"].(map[string]any)["status"] != "retired" {
		t.Fatalf("retire: %v", ret)
	}
	b.want(b.do("POST", fmt.Sprintf("/api/agents/%d/retire", botID), adminKey, nil, nil), 409)
	b.want(b.do("PATCH", fmt.Sprintf("/api/agents/%d", botID), adminKey, map[string]any{"purpose": "x"}, nil), 409)
	b.want(b.do("POST", fmt.Sprintf("/api/agents/%d/enable", botID), adminKey, nil, nil), 409) // retirement is terminal
	var after map[string]any
	a.want(a.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	for _, ag := range agents {
		if ag["name"] == "bot" {
			after = ag
		}
	}
	if after["status"] != "retired" || after["retired_at"] == nil {
		t.Fatalf("after enable: %v", after)
	}

	// On A, the key is an opaque 401 and the session is dead with it; the grants
	// are gone; the queue is empty; the name cannot be reused; the humans' trail
	// names the step.
	resp, _ := a.rpc(a.botKey, sid, "", "tools/list", nil)
	a.want(resp, 401)
	resp, _ = a.rpc(a.botKey, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	a.want(resp, 401)
	var grants []map[string]any
	a.want(a.do("GET", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, nil, &grants), 200)
	if len(grants) != 0 {
		t.Fatalf("grants after retirement on A: %v", grants)
	}
	var queue []map[string]any
	a.want(a.do("GET", "/api/approvals", adminKey, nil, &queue), 200)
	if len(queue) != 0 {
		t.Fatalf("parked call survived retirement: %v", queue)
	}
	a.want(a.do("POST", "/api/agents", adminKey, map[string]any{"name": "bot", "owner": "alice"}, nil), 409)
	if len(srv.Commands()) != 0 {
		t.Fatal("the withdrawn command ran")
	}
	var audit []map[string]any
	a.want(a.do("GET", "/api/audit", adminKey, nil, &audit), 200)
	found := false
	for _, ev := range audit {
		if ev["action"] == "agent.retired" && strings.Contains(ev["detail"].(string), "agent:bot ") && strings.Contains(ev["detail"].(string), "grants:2 parked:1") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no agent.retired row: %v", audit)
	}
	// The rogue agent (same owner, untouched) still works, and sees the parked
	// call's outcome is not its to collect.
	rsid := a.initialize(a.rogueKey)
	_, out = a.rpc(a.rogueKey, rsid, "", "broker/resume", map[string]any{"token": token})
	if out["error"] == nil {
		t.Fatal("another agent collected the retired agent's outcome")
	}
}

// An owner transfer moves four-eyes with it: the new owner may no longer
// approve, the old owner may, and the trail names both.
func TestOwnerTransferMovesFourEyes(t *testing.T) {
	srv := sshtest.Start(t, "root", "vaulted-pw")
	h := newMCPHarnessWith(t, approvalPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second} })
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	// alice (harness owner of bot) and bob, both in the rule's group.
	var alice, bob struct {
		Token string `json:"token"`
	}
	h.want(h.do("DELETE", "/api/users/1", adminKey, nil, nil), 200) // re-create alice inside the group
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "alice", "role": "approver", "groups": []string{"sre-oncall"}}, &alice), 201)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}}, &bob), 201)
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	var botID int
	for _, ag := range agents {
		h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/enable", int(ag["id"].(float64))), adminKey, nil, nil), 200)
		if ag["name"] == "bot" {
			botID = int(ag["id"].(float64))
		}
	}
	// Transfer bot from alice to bob (canonical, case-insensitive lookup).
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/owner", botID), adminKey, map[string]any{"owner": "BOB"}, nil), 200)
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/owner", botID), adminKey, map[string]any{"owner": "bob"}, nil), 409)
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/owner", botID), adminKey, map[string]any{"owner": "nobody"}, nil), 400)

	sid := h.initialize(h.botKey)
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "systemctl restart nginx"}})
	res := callResult(t, out)
	if res["status"] != "pending_approval" {
		t.Fatalf("%v", res)
	}
	callID := res["call_id"].(string)
	var queue []map[string]any
	h.want(h.do("GET", "/api/approvals", adminKey, nil, &queue), 200)
	if len(queue) != 1 || queue[0]["owner"] != "bob" {
		t.Fatalf("queue owner after transfer: %v", queue)
	}
	// bob is now the owner: 403. alice no longer is: she decides.
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", bob.Token, nil, nil), 403)
	var decided map[string]any
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", alice.Token, nil, &decided), 200)
	if decided["status"] != "executed" {
		t.Fatalf("decided: %v", decided)
	}
	var audit []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &audit), 200)
	found := false
	for _, ev := range audit {
		if ev["action"] == "agent.owner_changed" && strings.Contains(ev["detail"].(string), "from:alice to:bob") {
			found = true
		}
	}
	if !found {
		t.Fatal("no agent.owner_changed row naming both")
	}
}
