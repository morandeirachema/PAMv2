package api_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/mcp"
	"github.com/morandeirachema/pamv2/internal/agents/mcp/mcptest"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/alert"
)

// Phase 46 — a stop for one target.

// stopPolicy lets every agent that can authenticate ask: what an agent
// reaches is decided by its grants, which is what these tests are about.
const stopPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: creds
    tool: list_credentials
    effect: allow
  - id: jit
    tool: request_access
    effect: allow
  - id: hand-back
    tool: release_access
    effect: allow
  - id: read-only
    tool: ssh_exec
    when: { args.command: uptime }
    effect: allow
  - id: changes-need-a-human
    tool: ssh_exec
    effect: require_approval
    approvers: [sre-oncall]
    reason: "a change"
`

// stopRig is two replicas over one store, a host that accepts only the
// vaulted password registered twice (web and spare, both granted to bot and
// neither to rogue), bob who may stop and decide, and carol who audits.
type stopRig struct {
	a, b       *mcpHarness
	ssh        *sshtest.Server
	rec        *alert.Recorder
	bob, carol string
	web, spare int
}

func newStopRig(t *testing.T) *stopRig {
	t.Helper()
	srv := sshtest.Start(t, "root", "vaulted-pw")
	rec := alert.NewRecorder()
	a := newMCPHarnessWith(t, stopPolicy, func(o *api.Options) {
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		o.Alerts = rec
	})
	a.broker.WithApproval(a.st, a.vault, time.Hour)
	r := &stopRig{a: a, b: replicaWithAlerts(t, a, stopPolicy, rec), ssh: srv, rec: rec}
	target := func(name string) int {
		var tgt map[string]any
		a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": name, "host": srv.Host, "port": srv.Port}, &tgt), 201)
		id := int(tgt["id"].(float64))
		a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
		a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
		return id
	}
	r.web, r.spare = target("web"), target("spare")
	user := func(name, role string, groups ...string) string {
		var u struct {
			Token string `json:"token"`
		}
		a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": role, "groups": groups}, &u), 201)
		return u.Token
	}
	r.bob, r.carol = user("bob", "approver", "sre-oncall"), user("carol", "auditor")
	return r
}

// call is one tools/call on a replica, on a session of its own.
func call(h *mcpHarness, key, tool string, args map[string]any) map[string]any {
	h.t.Helper()
	return callResult(h.t, mustRPC(h, key, h.initialize(key), "tools/call", map[string]any{"name": tool, "arguments": args}))
}

// chainOf is the chain rows of one call, in order.
func chainOf(t *testing.T, h *mcpHarness, callID string) []store.ChainEvent {
	t.Helper()
	var rows []store.ChainEvent
	for _, ev := range mustChain(t, h) {
		if strings.Contains(ev.Detail, "call:"+callID) {
			rows = append(rows, ev)
		}
	}
	return rows
}

func actionsOf(rows []store.ChainEvent) string {
	var a []string
	for _, ev := range rows {
		a = append(a, ev.Action)
	}
	return strings.Join(a, " ")
}

// riskScore reads an agent's score the way an auditor does.
func riskScore(h *mcpHarness, key string, agent string) int {
	h.t.Helper()
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	for _, a := range agents {
		if a["name"] == agent {
			var rep struct {
				Score int `json:"score"`
			}
			h.want(h.do("GET", fmt.Sprintf("/api/agents/%d/risk", int(a["id"].(float64))), key, nil, &rep), 200)
			return rep.Score
		}
	}
	h.t.Fatalf("no agent %s", agent)
	return 0
}

const (
	notAuthorized  = "agent not authorized for target"
	stoppedBecause = "target web is disabled: incident 46"
)

// TestDisableTarget: a disabled target is absent for every tool exactly as an
// ungranted one is, on every replica at once; the record says it was stopped
// and counts it against nobody; a call parked for it is refused when it would
// run; nothing is deleted, and enabling restores it as it was.
func TestDisableTarget(t *testing.T) {
	r := newStopRig(t)
	a, b := r.a, r.b
	path := fmt.Sprintf("/api/targets/%d", r.web)
	uptime := map[string]any{"target": "web", "command": "uptime"}

	if res := call(a, a.botKey, "ssh_exec", uptime); res["status"] != "executed" {
		t.Fatalf("before the stop: %v", res)
	}
	// A change parks before the stop; it is decided after it.
	parked := call(a, a.botKey, "ssh_exec", map[string]any{"target": "web", "command": "systemctl restart nginx"})
	if parked["status"] != "pending_approval" {
		t.Fatalf("park: %v", parked)
	}
	parkedID, parkedToken := parked["call_id"].(string), parked["resume_token"].(string)

	// Who may stop a target, and how: an incident action, never an auditor's,
	// never without a reason, and only in the direction that changes something.
	a.want(a.do("POST", path+"/disable", r.carol, map[string]any{"reason": "x"}, nil), 403)
	a.want(a.do("POST", path+"/disable", a.botKey, map[string]any{"reason": "x"}, nil), 401)
	a.want(a.do("POST", path+"/disable", r.bob, nil, nil), 400)
	a.want(a.do("POST", path+"/disable", r.bob, map[string]any{"reason": "   "}, nil), 400)
	a.want(a.do("POST", path+"/disable", r.bob, map[string]any{"reason": strings.Repeat("x", 257)}, nil), 400)
	a.want(a.do("POST", "/api/targets/999999/disable", r.bob, map[string]any{"reason": "x"}, nil), 404)
	a.want(a.do("POST", path+"/enable", r.bob, nil, nil), 409)

	var tgt map[string]any
	a.want(a.do("POST", path+"/disable", r.bob, map[string]any{"reason": "incident 46"}, &tgt), 200)
	if tgt["name"] != "web" || tgt["disabled_at"] == nil || tgt["disabled_by"] != "bob" || tgt["disabled_reason"] != "incident 46" {
		t.Fatalf("disabled: %v", tgt)
	}
	b.want(b.do("POST", path+"/disable", adminKey, map[string]any{"reason": "me too"}, nil), 409)
	scoreBefore := riskScore(a, r.carol, "bot")

	// On the other replica, at its next request: the target is in no listing...
	listed := func(h *mcpHarness, key string) string {
		res := call(h, key, "list_targets", map[string]any{})
		var names []string
		for _, x := range res["result"].(map[string]any)["targets"].([]any) {
			names = append(names, x.(map[string]any)["name"].(string))
		}
		return strings.Join(names, ",")
	}
	if got := listed(b, a.botKey); got != "web-01,spare" {
		t.Fatalf("bot is listed %q", got)
	}
	// ...and every tool that names it answers what an agent with no grant on
	// it is answered. rogue holds none, here and before.
	ungranted := call(b, a.rogueKey, "ssh_exec", uptime)
	stopped := call(b, a.botKey, "ssh_exec", uptime)
	for who, res := range map[string]map[string]any{"rogue": ungranted, "bot": stopped} {
		if res["status"] != "failed" || res["isError"] != true || res["reason"] != notAuthorized {
			t.Fatalf("%s: %v", who, res)
		}
	}
	if res := call(b, a.botKey, "list_credentials", map[string]any{"target": "web"}); res["status"] != "failed" || res["reason"] != notAuthorized {
		t.Fatalf("list_credentials: %v", res)
	}
	// request_access cannot open it: it reads as a target that is not there.
	ask := map[string]any{"target": "web", "minutes": 5, "justification": "incident follow-up"}
	absent := call(b, a.rogueKey, "request_access", map[string]any{"target": "no-such-target", "minutes": 5, "justification": "x"})
	asked := call(b, a.rogueKey, "request_access", ask)
	if asked["status"] != "failed" || asked["reason"] != "target not available" || asked["reason"] != absent["reason"] {
		t.Fatalf("request_access on a disabled target: %v (an unknown one: %v)", asked, absent)
	}
	// Nor can a grant on it be handed back: nothing of it changes.
	released := call(b, a.botKey, "release_access", map[string]any{"target": "web"})
	if released["status"] != "failed" || released["reason"] != "no grant to release on that target" {
		t.Fatalf("release_access: %v", released)
	}
	if cmds := strings.Join(r.ssh.Commands(), "|"); cmds != "uptime" {
		t.Fatalf("the host ran %q after the stop", cmds)
	}
	// The other target is where it was.
	if res := call(b, a.botKey, "ssh_exec", map[string]any{"target": "spare", "command": "uptime"}); res["status"] != "executed" {
		t.Fatalf("a target that was not stopped: %v", res)
	}

	// The record tells the two refusals apart though the agents cannot. bot's
	// call was stopped, and the row says by what; rogue's failed on its own.
	rows := chainOf(t, a, stopped["call_id"].(string))
	if actionsOf(rows) != broker.ActionToolCallRequested+" "+broker.ActionToolCallStopped || !strings.Contains(rows[1].Detail, `reason:"`+stoppedBecause+`"`) {
		t.Fatalf("the stopped call's rows: %+v", rows)
	}
	if got := actionsOf(chainOf(t, a, ungranted["call_id"].(string))); got != broker.ActionToolCallRequested+" "+broker.ActionToolCallFailed {
		t.Fatalf("the ungranted call's rows: %s", got)
	}
	for _, id := range []string{asked["call_id"].(string), released["call_id"].(string)} {
		rows := chainOf(t, a, id)
		if len(rows) != 2 || rows[1].Action != broker.ActionToolCallStopped || !strings.Contains(rows[1].Detail, stoppedBecause) {
			t.Fatalf("rows of %s: %+v", id, rows)
		}
	}
	if n := countTrail(t, a.st, "bot", broker.ActionToolCallStopped, `reason:"`+stoppedBecause+`"`); n != 3 { // ssh_exec, list_credentials, release_access
		t.Fatalf("%d stopped rows under bot in the trail, want 3", n)
	}
	if n := countTrail(t, a.st, "bot", broker.ActionToolCallFailed, ""); n != 0 {
		t.Fatalf("%d of bot's stopped calls are in the trail as failures", n)
	}
	// So the stop is nobody's risk signal, and a probe still is one.
	if got := riskScore(a, r.carol, "bot"); got != scoreBefore {
		t.Fatalf("bot's risk moved from %d to %d on calls the stop refused", scoreBefore, got)
	}
	// rogue made three calls: on a target it holds no grant on and for a target
	// that does not exist, which are its own, and one the stop refused.
	// Two failed calls at 5 each (tool_failed, the one engine, PAMv2's Phase 13).
	if got := riskScore(a, r.carol, "rogue"); got != 10 {
		t.Fatalf("rogue's risk is %d, want 10", got)
	}

	// The call parked before the stop is refused when it would execute. The
	// human who approved it reads why; the agent collects what an agent
	// without the target is told.
	var decided map[string]any
	b.want(b.do("POST", "/api/approvals/"+parkedID+"/approve", r.bob, map[string]any{"reason": "go"}, &decided), 200)
	if decided["status"] != "failed" || decided["reason"] != stoppedBecause {
		t.Fatalf("the approver was told: %v", decided)
	}
	if n := countTrail(t, a.st, "bob", broker.ActionApprovalGranted, `status:failed reason:"`+stoppedBecause+`"`); n != 1 {
		t.Fatalf("%d approval rows saying why the call did not run, want 1", n)
	}
	collected := call(a, a.botKey, "collect_result", map[string]any{"resume_token": parkedToken})
	if collected["status"] != "failed" || collected["reason"] != notAuthorized {
		t.Fatalf("the agent collected: %v", collected)
	}
	want := strings.Join([]string{broker.ActionToolCallPending, broker.ActionApprovalGranted, broker.ActionToolCallRequested, broker.ActionToolCallStopped, broker.ActionToolCallResumed}, " ")
	if got := actionsOf(chainOf(t, a, parkedID)); got != want {
		t.Fatalf("the parked call's rows:\n got %s\nwant %s", got, want)
	}
	if cmds := strings.Join(r.ssh.Commands(), "|"); cmds != "uptime|uptime" {
		t.Fatalf("the host ran %q", cmds)
	}

	// Nothing was deleted, and a human sees the state wherever targets are shown.
	var creds, grants []map[string]any
	a.want(a.do("GET", path+"/credentials", adminKey, nil, &creds), 200)
	a.want(a.do("GET", path+"/grants", adminKey, nil, &grants), 200)
	if len(creds) != 1 || len(grants) != 1 || grants[0]["agent"] != "bot" {
		t.Fatalf("credentials %v, grants %v", creds, grants)
	}
	var all []map[string]any
	a.want(a.do("GET", "/api/targets", r.carol, nil, &all), 200)
	for _, x := range all {
		if (x["disabled_at"] != nil) != (x["name"] == "web") {
			t.Fatalf("listing: %v", all)
		}
	}
	var posture map[string]any
	a.want(a.do("GET", "/api/posture", r.carol, nil, &posture), 200)
	if posture["targets_disabled"] != float64(1) || posture["targets_by_kind"].(map[string]any)["ssh"] != float64(4) {
		t.Fatalf("posture: %v", posture)
	}

	// Enabling is the same kind of act, and puts everything back as it was.
	b.want(b.do("POST", path+"/enable", r.carol, nil, nil), 403)
	var enabled map[string]any
	b.want(b.do("POST", path+"/enable", r.bob, map[string]any{"reason": "contained"}, &enabled), 200)
	if enabled["name"] != "web" || enabled["disabled_at"] != nil || enabled["disabled_by"] != nil || enabled["disabled_reason"] != nil {
		t.Fatalf("enabled: %v", enabled)
	}
	a.want(a.do("POST", path+"/enable", r.bob, nil, nil), 409)
	if got := listed(a, a.botKey); got != "web-01,web,spare" {
		t.Fatalf("bot is listed %q after the release", got)
	}
	if res := call(a, a.botKey, "ssh_exec", uptime); res["status"] != "executed" || res["result"].(map[string]any)["output"] != "ran: uptime\n" {
		t.Fatalf("after the release: %v", res)
	}
	if res := call(a, a.rogueKey, "ssh_exec", uptime); res["reason"] != notAuthorized {
		t.Fatalf("enabling granted something: %v", res)
	}
	a.want(a.do("GET", "/api/posture", r.carol, nil, &posture), 200)
	if posture["targets_disabled"] != float64(0) {
		t.Fatalf("posture after the release: %v", posture)
	}

	// Both acts are in the trail under the human, and both were alerted.
	if n := countTrail(t, a.st, "bob", store.ActionTargetDisabled, `target:web kind:ssh id:`+fmt.Sprint(r.web)+` reason:"incident 46"`); n != 1 {
		t.Fatalf("%d target.disabled rows, want 1", n)
	}
	if n := countTrail(t, a.st, "bob", store.ActionTargetEnabled, `reason:"contained" disabled_by:"bob" disabled_at:`); n != 1 {
		t.Fatalf("%d target.enabled rows, want 1", n)
	}
	evs, err := a.st.ListAudit(t.Context(), 5000)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.Action == store.ActionTargetDisabled && ev.Actor != "bob" {
			t.Fatalf("the disable that lost is in the trail: %+v", ev)
		}
	}
	if types := collectAlerts(r.rec); types[store.ActionTargetDisabled] != 1 || types[store.ActionTargetEnabled] != 1 {
		t.Fatalf("alerts: %v", types)
	}
}

// TestDisabledUpstreamTarget: the tools of a disabled upstream leave
// tools/list on every replica, a call to one is stopped without reaching the
// upstream, they cannot be delegated, the pins stay, and enabling brings the
// tools back with no re-pin.
func TestDisabledUpstreamTarget(t *testing.T) {
	const pol = gatewayPolicy + `
  - id: orchestrate
    tool: delegate
    agents: [bot]
    effect: allow
`
	up := mcptest.Start(t, "up-secret", mcptest.Tool{Name: "query", Description: "q", Schema: querySchema})
	a := newMCPHarnessWith(t, pol, func(o *api.Options) { o.Upstream = mcp.ClientConfig{AllowHTTP: true} })
	b := secondReplica(t, a, pol)
	var tgt map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "billing", "kind": "mcp", "url": up.URL}, &tgt), 201)
	id := int(tgt["id"].(float64))
	path := fmt.Sprintf("/api/targets/%d", id)
	a.want(a.do("POST", path+"/credentials", adminKey, map[string]any{"kind": "bearer", "secret": "up-secret"}, nil), 201)
	a.want(a.do("POST", path+"/pin", adminKey, nil, nil), 200)
	for _, agent := range []string{"bot", "rogue"} {
		a.want(a.do("POST", path+"/grants", adminKey, map[string]any{"agent": agent}, nil), 201)
	}
	tools := func(h *mcpHarness) string {
		_, out := h.rpc(a.botKey, h.initialize(a.botKey), "", "tools/list", nil)
		return strings.Join(ruledTools(t, out), ",")
	}
	query := map[string]any{"sql": "select 1"}

	if got := tools(b); got != "billing__query,delegate,list_targets" {
		t.Fatalf("before the stop B lists %s", got)
	}
	if res := call(b, a.botKey, "billing__query", query); res["status"] != "executed" {
		t.Fatalf("before the stop: %v", res)
	}
	calls := len(up.Calls())

	a.want(a.do("POST", path+"/disable", adminKey, map[string]any{"reason": "upstream compromised"}, nil), 200)
	// B never heard of the stop except through the store.
	if got := tools(b); got != "delegate,list_targets" {
		t.Fatalf("after the stop B lists %s", got)
	}
	res := call(b, a.botKey, "billing__query", query)
	if res["status"] != "failed" || res["reason"] != notAuthorized {
		t.Fatalf("a call to a disabled upstream's tool: %v", res)
	}
	rows := chainOf(t, a, res["call_id"].(string))
	if actionsOf(rows) != broker.ActionToolCallRequested+" "+broker.ActionToolCallStopped || !strings.Contains(rows[1].Detail, "target billing is disabled: upstream compromised") {
		t.Fatalf("its rows: %+v", rows)
	}
	if len(up.Calls()) != calls {
		t.Fatalf("the upstream was called %d more times after the stop", len(up.Calls())-calls)
	}
	// Its tools are nobody's to hand on, and the refusal is the one a
	// delegator without the target gets.
	del := call(b, a.botKey, "delegate", map[string]any{"agent": "rogue", "minutes": 5, "tools": []string{"billing__query"}})
	if del["status"] != "failed" || del["reason"] != "tool billing__query cannot be delegated: the delegating agent may not call it" {
		t.Fatalf("delegating a disabled upstream's tool: %v", del)
	}
	if rows := chainOf(t, a, del["call_id"].(string)); len(rows) != 2 || rows[1].Action != broker.ActionToolCallStopped {
		t.Fatalf("the delegation's rows: %+v", rows)
	}
	var none []map[string]any
	a.want(a.do("GET", "/api/delegations", adminKey, nil, &none), 200)
	if len(none) != 0 {
		t.Fatalf("a delegation was minted: %v", none)
	}

	// The pins are where they were, and so the tools are back at once.
	var pins []map[string]any
	a.want(a.do("GET", path+"/tools", adminKey, nil, &pins), 200)
	if len(pins) != 1 || pins[0]["tool_name"] != "query" {
		t.Fatalf("pins of a disabled target: %v", pins)
	}
	b.want(b.do("POST", path+"/enable", adminKey, map[string]any{"reason": "rotated and re-checked"}, nil), 200)
	if got := tools(a); got != "billing__query,delegate,list_targets" {
		t.Fatalf("after the release A lists %s", got)
	}
	if res := call(a, a.botKey, "billing__query", query); res["status"] != "executed" {
		t.Fatalf("after the release: %v", res)
	}
	if len(up.Calls()) != calls+1 {
		t.Fatalf("the upstream saw %d calls after the release, want 1", len(up.Calls())-calls)
	}
}

// trailDown refuses the two rows a stop writes, as a trail that is down would.
type trailDown struct{ *memstore.Memstore }

func (d trailDown) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == store.ActionTargetDisabled || e.Action == store.ActionTargetEnabled {
		return fmt.Errorf("trail down")
	}
	return d.Memstore.AppendAudit(ctx, e)
}

// TestTargetStopFailsClosed: a stop the trail cannot record is not a stop,
// and a release it cannot record is not a release. The human is told, and the
// target is in the state it was in.
func TestTargetStopFailsClosed(t *testing.T) {
	r := newStopRig(t)
	a := r.a
	s, err := api.New(trailDown{a.st}, a.vault, a.resolver, api.Options{Version: "test", Agents: a.verifier, Broker: newBrokerOver(t, a.st, stopPolicy),
		SessionKey: []byte("0123456789abcdef0123456789abcdef"), SSH: sshexec.Config{Timeout: 5 * time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	down := &mcpHarness{harness: &harness{t: t, srv: hs, st: a.st}}
	path := fmt.Sprintf("/api/targets/%d", r.web)
	uptime := map[string]any{"target": "web", "command": "uptime"}

	var e map[string]any
	down.want(down.do("POST", path+"/disable", r.bob, map[string]any{"reason": "incident 46"}, &e), 503)
	if !strings.Contains(fmt.Sprint(e["error"]), "the target was not changed") {
		t.Fatalf("the human was told: %v", e)
	}
	if got, err := a.st.GetTarget(t.Context(), int64(r.web)); err != nil || got.Disabled() {
		t.Fatalf("an unrecorded stop holds: %+v %v", got, err)
	}
	if res := call(a, a.botKey, "ssh_exec", uptime); res["status"] != "executed" {
		t.Fatalf("after the stop that was not: %v", res)
	}

	// A stop that was recorded survives a release that cannot be, whole.
	a.want(a.do("POST", path+"/disable", r.bob, map[string]any{"reason": "incident 46"}, nil), 200)
	before, _ := a.st.GetTarget(t.Context(), int64(r.web))
	down.want(down.do("POST", path+"/enable", adminKey, map[string]any{"reason": "contained"}, nil), 503)
	after, err := a.st.GetTarget(t.Context(), int64(r.web))
	if err != nil || !after.Disabled() || !after.DisabledAt.Equal(*before.DisabledAt) || after.DisabledBy != "bob" || after.DisabledReason != "incident 46" {
		t.Fatalf("an unrecorded release took, or lost the stop it did not end: %+v %v", after, err)
	}
	if res := call(a, a.botKey, "ssh_exec", uptime); res["status"] != "failed" {
		t.Fatalf("after the release that was not: %v", res)
	}
	if n := countTrail(t, a.st, "bob", store.ActionTargetDisabled, ""); n != 1 {
		t.Fatalf("%d target.disabled rows, want the one that was recorded", n)
	}
}

// TestEveryTargetToolHonoursTheStop: one target of every kind a native tool
// reaches, none with anything behind it, each granted to bot. Enabled, every
// call gets as far as needing a credential; disabled, every call is refused as
// an ungranted one is and recorded as stopped. No tool has a path of its own
// around the stop.
func TestEveryTargetToolHonoursTheStop(t *testing.T) {
	h := newMCPHarness(t, "rules:\n  - id: anything\n    effect: allow\n")
	ids := map[string]int{}
	for _, tg := range []map[string]any{
		{"name": "t-ssh", "host": "127.0.0.1", "port": 1},
		{"name": "t-pg", "kind": "postgres", "host": "127.0.0.1", "port": 1, "database": "d"},
		{"name": "t-sql", "kind": "mssql", "host": "sql.example.internal", "database": "erp"},
		{"name": "t-http", "kind": "http", "url": "https://api.example.internal/api", "allow": []string{"GET /**"}},
		{"name": "t-k8s", "kind": "k8s", "url": "https://10.0.0.1:6443"},
		{"name": "t-win", "kind": "winrm", "url": "https://win01.example.internal:5986/wsman"},
	} {
		var out map[string]any
		h.want(h.do("POST", "/api/targets", adminKey, tg, &out), 201)
		id := int(out["id"].(float64))
		ids[tg["name"].(string)] = id
		grant := map[string]any{"agent": "bot"}
		if tg["kind"] == "k8s" {
			grant["namespaces"] = []string{"payments"}
		}
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, grant, nil), 201)
	}
	calls := []struct {
		tool string
		args map[string]any
	}{
		{"ssh_exec", map[string]any{"target": "t-ssh", "command": "uptime"}},
		{"db_query", map[string]any{"target": "t-pg", "sql": "SELECT 1"}},
		{"db_query", map[string]any{"target": "t-sql", "sql": "SELECT 1"}},
		{"http_call", map[string]any{"target": "t-http", "method": "GET", "path": "/v1/items"}},
		{"k8s_get", map[string]any{"target": "t-k8s", "namespace": "payments", "kind": "pods"}},
		{"k8s_logs", map[string]any{"target": "t-k8s", "namespace": "payments", "pod": "web-1"}},
		{"k8s_rollout_restart", map[string]any{"target": "t-k8s", "namespace": "payments", "kind": "deployments", "name": "web"}},
		{"winrm_exec", map[string]any{"target": "t-win", "command": "hostname"}},
	}
	// Enabled: the grant holds, so each call fails further on, for want of a
	// credential, and as the agent's own failure.
	for _, c := range calls {
		res := call(h, h.botKey, c.tool, c.args)
		if res["status"] != "failed" || res["reason"] == notAuthorized {
			t.Fatalf("%s on an enabled %v: %v", c.tool, c.args["target"], res)
		}
		if got := actionsOf(chainOf(t, h, res["call_id"].(string))); got != broker.ActionToolCallRequested+" "+broker.ActionToolCallFailed {
			t.Fatalf("%s on an enabled target, rows: %s", c.tool, got)
		}
	}
	for name, id := range ids {
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/disable", id), adminKey, map[string]any{"reason": "drill " + name}, nil), 200)
	}
	for _, c := range calls {
		res := call(h, h.botKey, c.tool, c.args)
		if res["status"] != "failed" || res["reason"] != notAuthorized {
			t.Fatalf("%s on a disabled %v: %v", c.tool, c.args["target"], res)
		}
		rows := chainOf(t, h, res["call_id"].(string))
		want := fmt.Sprintf(`reason:"target %s is disabled: drill %s"`, c.args["target"], c.args["target"])
		if actionsOf(rows) != broker.ActionToolCallRequested+" "+broker.ActionToolCallStopped || !strings.Contains(rows[1].Detail, want) {
			t.Fatalf("%s on a disabled target, rows: %+v", c.tool, rows)
		}
	}
	for name := range ids {
		if res := call(h, h.botKey, "list_credentials", map[string]any{"target": name}); res["reason"] != notAuthorized {
			t.Fatalf("list_credentials on a disabled %s: %v", name, res)
		}
	}
	res := call(h, h.botKey, "list_targets", map[string]any{})
	if listed := res["result"].(map[string]any)["targets"].([]any); len(listed) != 1 || listed[0].(map[string]any)["name"] != "web-01" {
		t.Fatalf("list_targets with six targets disabled: %v", listed)
	}
}
