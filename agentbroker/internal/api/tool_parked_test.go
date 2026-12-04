package api_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 45 — approvals from a standard MCP client. Every test here speaks to
// the front door the way such a client does: initialize, tools/list and
// tools/call, and no other method.

// parkedRig is the approval story's cast: a host that accepts only the
// vaulted password, bot granted to it under a rule that needs a human, and
// bob, who may decide (alice owns bot, so she may not).
type parkedRig struct {
	*mcpHarness
	ssh *sshtest.Server
	bob string
	sid string
}

func newParkedRig(t *testing.T, tweak func(*api.Options)) *parkedRig {
	t.Helper()
	return newParkedRigWith(t, approvalPolicy, tweak)
}

// newParkedRigWith is the rig under another policy.
func newParkedRigWith(t *testing.T, policyYAML string, tweak func(*api.Options)) *parkedRig {
	t.Helper()
	srv := sshtest.Start(t, "root", "vaulted-pw")
	h := newMCPHarnessWith(t, policyYAML, func(o *api.Options) {
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		if tweak != nil {
			tweak(o)
		}
	})
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	var bob struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}}, &bob), 201)
	return &parkedRig{mcpHarness: h, ssh: srv, bob: bob.Token, sid: h.initialize(h.botKey)}
}

// tool is one tools/call as the given agent, flattened.
func (r *parkedRig) tool(key, sid, name string, args map[string]any) map[string]any {
	r.t.Helper()
	return callResult(r.t, mustRPC(r.mcpHarness, key, sid, "tools/call", map[string]any{"name": name, "arguments": args}))
}

// park makes bot's production call and returns its resume token and call id.
func (r *parkedRig) park(command string) (token, callID string) {
	r.t.Helper()
	res := r.tool(r.botKey, r.sid, "ssh_exec", map[string]any{"target": "prd", "command": command})
	if res["status"] != "pending_approval" || res["isError"] != false {
		r.t.Fatalf("park: %v", res)
	}
	return res["resume_token"].(string), res["call_id"].(string)
}

// rowsOf is the chain actions of one call, in order.
func (r *parkedRig) rowsOf(callID string) string {
	r.t.Helper()
	var actions []string
	for _, ev := range mustChain(r.t, r.mcpHarness) {
		if strings.Contains(ev.Detail, "call:"+callID) {
			actions = append(actions, ev.Action)
		}
	}
	return strings.Join(actions, " ")
}

func (r *parkedRig) trail() []store.AuditEvent {
	r.t.Helper()
	evs, err := r.st.ListAudit(r.t.Context(), 5000)
	if err != nil {
		r.t.Fatal(err)
	}
	return evs
}

// argsDigest is the digest ProcessCall would have stored the arguments under.
func argsDigest(args map[string]any) string {
	raw, _ := json.Marshal(args)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// TestCollectFromAStandardClient: a require_approval call is parked, decided
// and collected with tools alone, and the token that collects it rests
// nowhere: not in the chain, not in the trail, not in the argument store.
func TestCollectFromAStandardClient(t *testing.T) {
	r := newParkedRig(t, nil)

	// The instructions a client hands its model name both tools.
	_, out := r.rpc(r.botKey, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	if instr, _ := out["result"].(map[string]any)["instructions"].(string); !strings.Contains(instr, "collect_result") || !strings.Contains(instr, "withdraw_call") {
		t.Fatalf("instructions do not name the tools: %q", instr)
	}
	// Every agent is listed them: no rule of this policy could ever match rogue.
	rsid := r.initialize(r.rogueKey)
	_, out = r.rpc(r.rogueKey, rsid, "", "tools/list", nil)
	if names := strings.Join(toolNames(out), ","); names != "collect_result,withdraw_call" {
		t.Fatalf("rogue is listed %s", names)
	}
	for _, tl := range out["result"].(map[string]any)["tools"].([]any) {
		m := tl.(map[string]any)
		schema := m["inputSchema"].(map[string]any)
		if m["description"] == "" || fmt.Sprint(schema["required"]) != "[resume_token]" || schema["additionalProperties"] != false ||
			schema["properties"].(map[string]any)["resume_token"].(map[string]any)["type"] != "string" {
			t.Fatalf("listing of %v: %v", m["name"], m)
		}
	}

	// The pending outcome names the tool to call.
	command := map[string]any{"target": "prd", "command": "systemctl restart nginx"}
	res := r.tool(r.botKey, r.sid, "ssh_exec", command)
	if res["status"] != "pending_approval" || !strings.Contains(fmt.Sprint(res["next"]), "collect_result") || !strings.Contains(fmt.Sprint(res["next"]), "withdraw_call") {
		t.Fatalf("park: %v", res)
	}
	token, callID := res["resume_token"].(string), res["call_id"].(string)
	collect := map[string]any{"resume_token": token}

	// Before the decision: pending again, not an error, the token not spent.
	res = r.tool(r.botKey, r.sid, "collect_result", collect)
	if res["status"] != "pending_approval" || res["call_id"] != callID || res["isError"] != false || res["resume_token"] != nil ||
		!strings.Contains(fmt.Sprint(res["next"]), "collect_result") {
		t.Fatalf("poll: %v", res)
	}
	// A token is the parking agent's alone. The refusal is a tool result a
	// model can read, and it spent nothing.
	res = r.tool(r.rogueKey, rsid, "collect_result", collect)
	if res["isError"] != true || res["status"] != "failed" || res["call_id"] != "" || strings.Contains(res["text"].(string), token) {
		t.Fatalf("a stranger's collection: %v", res)
	}

	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.bob, map[string]any{"reason": "change window"}, &decided), 200)
	if decided["status"] != "executed" {
		t.Fatalf("decided: %v", decided)
	}

	// The call's own outcome, result included, exactly once. The token is the
	// agent's, not the session's: a session opened since collects with it.
	res = r.tool(r.botKey, r.initialize(r.botKey), "collect_result", collect)
	if res["status"] != "executed" || res["isError"] != false || res["call_id"] != callID || res["tool"] != "ssh_exec" || res["next"] != nil ||
		res["result"].(map[string]any)["output"] != "ran: systemctl restart nginx\n" {
		t.Fatalf("collect: %v", res)
	}
	res = r.tool(r.botKey, r.sid, "collect_result", collect)
	if res["isError"] != true || res["status"] != "failed" || !strings.Contains(res["reason"].(string), "already-used") {
		t.Fatalf("a second collection: %v", res)
	}
	if cmds := strings.Join(r.ssh.Commands(), "|"); cmds != "systemctl restart nginx" {
		t.Fatalf("host ran %q", cmds)
	}

	// The record. The chain holds the rows the method writes and no other; the
	// resumed row names the token by the prefix of its hash, as it always did.
	want := strings.Join([]string{broker.ActionToolCallPending, broker.ActionApprovalGranted, broker.ActionToolCallRequested, broker.ActionToolCallExecuted, broker.ActionToolCallResumed}, " ")
	if got := r.rowsOf(callID); got != want {
		t.Fatalf("chain rows of the call:\n got %s\nwant %s", got, want)
	}
	chain := mustChain(t, r.mcpHarness)
	if last := chain[len(chain)-1]; last.Action != broker.ActionToolCallResumed || !strings.Contains(last.Detail, "resume_jti:"+auth.TokenHash(token)[:16]) {
		t.Fatalf("resumed row: %+v", last)
	}
	// Nothing recorded carries the token or was made in the tool's name: four
	// collections were asked for and one was delivered.
	for _, ev := range chain {
		if strings.Contains(ev.Detail, token) || strings.Contains(ev.Detail, "collect_result") {
			t.Fatalf("the chain carries the collection's arguments: %+v", ev)
		}
	}
	resumed := 0
	for _, ev := range r.trail() {
		if strings.Contains(ev.Detail, token) || strings.Contains(ev.Detail, "collect_result") {
			t.Fatalf("the trail carries the collection's arguments: %+v", ev)
		}
		if ev.Action == broker.ActionToolCallResumed {
			resumed++
			if ev.Actor != "bot" || !strings.Contains(ev.Detail, `tool:"ssh_exec" call:`+callID+" status:executed") || !strings.HasSuffix(ev.Detail, "via:mcp") {
				t.Fatalf("resumed trail row: %+v", ev)
			}
		}
	}
	if resumed != 1 {
		t.Fatalf("%d resumed rows in the trail, want 1", resumed)
	}
	// The argument store keeps what ProcessCall was given (the parked call's
	// arguments are there) and was never given the token.
	if _, err := r.st.GetCallArgs(t.Context(), argsDigest(command)); err != nil {
		t.Fatalf("the parked call's arguments are not stored: %v", err)
	}
	if raw, err := r.st.GetCallArgs(t.Context(), argsDigest(collect)); err == nil {
		t.Fatalf("the resume token is in the argument store: %s", raw)
	}
}

// TestWithdrawFromAStandardClient: the parking agent cancels its call with a
// tool; nobody else can; the call can no longer be decided and never ran.
func TestWithdrawFromAStandardClient(t *testing.T) {
	r := newParkedRig(t, nil)
	token, callID := r.park("reboot")
	withdraw := map[string]any{"resume_token": token}

	rsid := r.initialize(r.rogueKey)
	if res := r.tool(r.rogueKey, rsid, "withdraw_call", withdraw); res["isError"] != true || res["status"] != "failed" || res["call_id"] != "" {
		t.Fatalf("a stranger's withdrawal: %v", res)
	}
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", r.bob, nil, &queue), 200)
	if len(queue) != 1 {
		t.Fatalf("a stranger emptied the queue: %v", queue)
	}

	// The outcome is the withdrawn call's (failed); the tool did what it was
	// asked, so the result is not an error.
	res := r.tool(r.botKey, r.sid, "withdraw_call", withdraw)
	if res["status"] != "failed" || res["call_id"] != callID || res["isError"] != false || !strings.Contains(res["reason"].(string), "withdrawn by the requesting agent") {
		t.Fatalf("withdraw: %v", res)
	}
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.bob, nil, nil), 404)
	if res := r.tool(r.botKey, r.sid, "withdraw_call", withdraw); res["isError"] != true || !strings.Contains(res["reason"].(string), "no parked call or open plan of yours") {
		t.Fatalf("a second withdrawal: %v", res)
	}
	// The cancellation is collectable, once, and it is the call's failure.
	if res := r.tool(r.botKey, r.sid, "collect_result", withdraw); res["status"] != "failed" || res["isError"] != true || res["call_id"] != callID ||
		!strings.Contains(res["reason"].(string), "withdrawn") {
		t.Fatalf("collecting the withdrawn call: %v", res)
	}
	if n := len(r.ssh.Commands()); n != 0 {
		t.Fatalf("a withdrawn call ran %d commands", n)
	}
	want := strings.Join([]string{broker.ActionToolCallPending, broker.ActionToolCallWithdrawn, broker.ActionToolCallResumed}, " ")
	if got := r.rowsOf(callID); got != want {
		t.Fatalf("chain rows of the call:\n got %s\nwant %s", got, want)
	}
	if n := countTrail(t, r.st, "bot", broker.ActionToolCallWithdrawn, "call:"+callID); n != 1 {
		t.Fatalf("%d withdrawn rows in the trail, want 1", n)
	}
	for _, ev := range mustChain(t, r.mcpHarness) {
		if strings.Contains(ev.Detail, token) || strings.Contains(ev.Detail, "withdraw_call") {
			t.Fatalf("the chain carries the withdrawal's arguments: %+v", ev)
		}
	}
}

// TestParkedToolsRefuseBadArguments: the one argument is held as a declared
// schema is, the refusal is a result the model can read, it echoes no value,
// and a refused request leaves no row anywhere.
func TestParkedToolsRefuseBadArguments(t *testing.T) {
	r := newParkedRig(t, nil)
	token, callID := r.park("uptime")
	chainBefore, trailBefore := len(mustChain(t, r.mcpHarness)), len(r.trail())

	for _, name := range []string{"collect_result", "withdraw_call"} {
		for _, c := range []struct {
			why  string
			args map[string]any
			want string
		}{
			{"no argument", map[string]any{}, `"resume_token" is required`},
			{"the method's parameter name", map[string]any{"token": token}, "is not declared"},
			{"an argument beside the token", map[string]any{"resume_token": token, "force": true}, "is not declared"},
			{"a token that is not a string", map[string]any{"resume_token": 7}, "must be a string"},
			{"an empty token", map[string]any{"resume_token": ""}, "must not be empty"},
		} {
			res := r.tool(r.botKey, r.sid, name, c.args)
			if res["isError"] != true || res["status"] != "failed" || res["tool"] != name || res["call_id"] != "" || !strings.Contains(res["reason"].(string), c.want) {
				t.Fatalf("%s, %s: %v", name, c.why, res)
			}
			if strings.Contains(res["text"].(string), token) {
				t.Fatalf("%s, %s: the refusal echoes the token: %v", name, c.why, res["text"])
			}
		}
		// Arguments left out altogether are an empty object, as for any tool.
		res := callResult(t, mustRPC(r.mcpHarness, r.botKey, r.sid, "tools/call", map[string]any{"name": name}))
		if res["isError"] != true || !strings.Contains(res["reason"].(string), "is required") {
			t.Fatalf("%s without arguments: %v", name, res)
		}
	}
	if c, tr := len(mustChain(t, r.mcpHarness)), len(r.trail()); c != chainBefore || tr != trailBefore {
		t.Fatalf("refused requests were recorded: chain %d -> %d, trail %d -> %d", chainBefore, c, trailBefore, tr)
	}
	// None of it touched the call: it is still parked and its token still live.
	if res := r.tool(r.botKey, r.sid, "collect_result", map[string]any{"resume_token": token}); res["status"] != "pending_approval" || res["call_id"] != callID {
		t.Fatalf("the call after the refusals: %v", res)
	}
}

// TestParkedToolsUnderTheKillSwitch: while the stop is engaged nothing is
// collected and nothing is withdrawn, the token is not spent, and once it is
// released the call is where it was.
func TestParkedToolsUnderTheKillSwitch(t *testing.T) {
	r := newParkedRig(t, nil)
	token, callID := r.park("systemctl restart nginx")
	args := map[string]any{"resume_token": token}
	r.want(r.do("POST", "/api/killswitch", r.bob, map[string]any{"engaged": true, "reason": "incident 45"}, nil), 200)
	chainBefore := len(mustChain(t, r.mcpHarness))

	for _, name := range []string{"collect_result", "withdraw_call"} {
		res := r.tool(r.botKey, r.sid, name, args)
		if res["isError"] != true || res["status"] != "failed" || res["call_id"] != callID || !strings.Contains(res["reason"].(string), "kill switch engaged: incident 45") {
			t.Fatalf("%s while engaged: %v", name, res)
		}
	}
	if n := len(mustChain(t, r.mcpHarness)); n != chainBefore {
		t.Fatalf("a refused collection or withdrawal was chained: %d -> %d rows", chainBefore, n)
	}
	if n := countTrail(t, r.st, "bot", broker.ActionToolCallWithdrawn, ""); n != 0 {
		t.Fatalf("a withdrawal the kill switch refused is in the trail (%d rows)", n)
	}

	r.want(r.do("POST", "/api/killswitch", r.bob, map[string]any{"engaged": false, "reason": "contained"}, nil), 200)
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", r.bob, nil, &queue), 200)
	if len(queue) != 1 || queue[0]["call_id"] != callID {
		t.Fatalf("the call did not survive the stop: %v", queue)
	}
	if res := r.tool(r.botKey, r.sid, "collect_result", args); res["status"] != "pending_approval" || res["isError"] != false {
		t.Fatalf("the token did not survive the stop: %v", res)
	}
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.bob, nil, nil), 200)
	if res := r.tool(r.botKey, r.sid, "collect_result", args); res["status"] != "executed" {
		t.Fatalf("collect after release: %v", res)
	}
}

// TestParkedToolsNeedNoRule: collecting is not a call. No rule can name the
// two tools, an evaluation of one says so instead of answering an implicit
// deny, and an agent at its rate limit can still wait for its answer.
func TestParkedToolsNeedNoRule(t *testing.T) {
	r := newParkedRig(t, func(o *api.Options) { o.RatePerMin = 1 })
	token, callID := r.park("systemctl restart nginx")
	args := map[string]any{"resume_token": token}

	// The minute's one call is spent: the next call is refused...
	if res := r.tool(r.botKey, r.sid, "ssh_exec", map[string]any{"target": "prd", "command": "uptime"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "rate limit") {
		t.Fatalf("the rate limit did not hold: %v", res)
	}
	// ...and the wait for a human is not a call.
	for i := 0; i < 3; i++ {
		if res := r.tool(r.botKey, r.sid, "collect_result", args); res["status"] != "pending_approval" {
			t.Fatalf("poll %d at the rate limit: %v", i, res)
		}
	}
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.bob, nil, nil), 200)
	if res := r.tool(r.botKey, r.sid, "collect_result", args); res["status"] != "executed" {
		t.Fatalf("collect at the rate limit: %v", res)
	}

	for _, name := range []string{"collect_result", "withdraw_call"} {
		var e map[string]any
		r.want(r.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "bot", "tool": name, "args": map[string]any{"resume_token": "x"}}, &e), 400)
		if !strings.Contains(fmt.Sprint(e["error"]), "answered without policy") {
			t.Fatalf("evaluate %s: %v", name, e)
		}
		// A candidate policy that names one is refused by the loader the live one uses.
		candidate := "rules:\n  - id: no-collecting\n    tool: " + name + "\n    effect: deny\n"
		r.want(r.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": candidate}, &e), 400)
		if !strings.Contains(fmt.Sprint(e["error"]), "is reserved") {
			t.Fatalf("simulate a rule on %s: %v", name, e)
		}
	}
}

// TestDelegatedAgentCollects: a delegated identity names only the tools it was
// handed, and collects what it parked all the same; the two tools are
// nobody's to delegate.
func TestDelegatedAgentCollects(t *testing.T) {
	r := newDelegationRig(t)
	if res := r.call(r.keys["orch"], "delegate", map[string]any{"agent": "worker", "minutes": 10, "tools": []string{"ssh_exec", "collect_result"}}); res["status"] != "failed" ||
		!strings.Contains(res["reason"].(string), "needs no delegation") {
		t.Fatalf("delegating collect_result: %v", res)
	}
	token, _ := r.delegate(r.keys["orch"], "worker", 10, "ssh_exec")
	sid := r.initialize(token)
	_, lst := r.rpc(token, sid, "", "tools/list", nil)
	if names := strings.Join(toolNames(lst), ","); names != "collect_result,ssh_exec,withdraw_call" {
		t.Fatalf("the child is listed %s", names)
	}
	res := callResult(t, mustRPC(r.mcpHarness, token, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "systemctl restart nginx"}}))
	if res["status"] != "pending_approval" {
		t.Fatalf("park: %v", res)
	}
	callID, resume := res["call_id"].(string), res["resume_token"].(string)
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.sam, nil, nil), 200)
	// The delegator holds no token of its child's.
	osid := r.initialize(r.keys["orch"])
	if got := callResult(t, mustRPC(r.mcpHarness, r.keys["orch"], osid, "tools/call", map[string]any{"name": "collect_result", "arguments": map[string]any{"resume_token": resume}})); got["isError"] != true {
		t.Fatalf("the delegator collected its child's call: %v", got)
	}
	got := callResult(t, mustRPC(r.mcpHarness, token, sid, "tools/call", map[string]any{"name": "collect_result", "arguments": map[string]any{"resume_token": resume}}))
	if got["status"] != "executed" || got["call_id"] != callID {
		t.Fatalf("the child's collection: %v", got)
	}
	chain := mustChain(t, r.mcpHarness)
	if last := chain[len(chain)-1]; last.Action != broker.ActionToolCallResumed || last.Actor != "worker" || !strings.Contains(last.Detail, "actor_chain:orch>worker") {
		t.Fatalf("resumed row: %+v", last)
	}
}
