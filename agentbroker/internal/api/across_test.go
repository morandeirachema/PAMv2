package api_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp/mcptest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 64 — policy across calls.

const erpRules = `
  - id: inv
    tool: list_targets
    effect: allow
  - id: no-dana
    tool: erp__create_po
    when: { caller.user: dana }
    effect: deny
  - id: create
    tool: erp__create_po
    effect: allow
`

// erpLoose lets anyone approve and pay; erpStrict adds the two rules that
// read the record.
const erpLoose = "rules:" + erpRules + `
  - id: approve
    tool: erp__approve_po
    effect: allow
  - id: pay
    tool: erp__pay_po
    effect: allow
`

const erpStrict = "rules:" + erpRules + `
  - id: no-self-approval
    tool: erp__approve_po
    after: { tool: erp__create_po, same: user, within_minutes: 60 }
    effect: deny
    reason: "whoever created an order does not approve one"
  - id: second-look
    tool: erp__pay_po
    after: { tool: erp__approve_po, same: run, within_minutes: 60 }
    effect: require_approval
    approvers: [finance]
    reason: "paid in the run that approved it"
  - id: approve
    tool: erp__approve_po
    effect: allow
  - id: pay
    tool: erp__pay_po
    effect: allow
`

func mustEngine(t *testing.T, doc string) *policy.Engine {
	t.Helper()
	eng, err := policy.Load(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

// TestSeparationOfDutiesAcrossCalls: purchase orders at an upstream, reached
// by several people through one agent. Whoever created an order does not
// approve one, in any run of theirs; somebody else does; an order nobody was
// allowed to create counts for nothing; and what a run approved it does not
// pay without a second human, while another run may. A rehearsal of the rule
// against the record names the one call it would have refused, and a what-if
// reads the same record.
func TestSeparationOfDutiesAcrossCalls(t *testing.T) {
	idp := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: idp.URL, JWKSURL: idp.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser}})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	up := mcptest.Start(t, "erp-secret-value-0123",
		mcptest.Tool{Name: "create_po", Description: "create a purchase order", Schema: map[string]any{"type": "object"}},
		mcptest.Tool{Name: "approve_po", Description: "approve a purchase order", Schema: map[string]any{"type": "object"}},
		mcptest.Tool{Name: "pay_po", Description: "pay a purchase order", Schema: map[string]any{"type": "object"}})
	h := newMCPHarnessWith(t, erpLoose, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
		o.Upstream = mcp.ClientConfig{AllowHTTP: true}
	})
	late.st = h.st
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "copilot", "owner": "alice", "identity": map[string]any{"issuer": idp.URL, "client": copilotClient}}, nil), 201)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "erp", "kind": "mcp", "url": up.URL}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"kind": "bearer", "secret": "erp-secret-value-0123"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/pin", tid), adminKey, nil, nil), 200)
	for _, agent := range []string{"copilot", "bot", "rogue"} {
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": agent}, nil), 201)
	}
	as := func(sub string) string {
		return idp.Token(t, "ES256", jwtidtest.Claims{Sub: sub, Extra: map[string]any{"client_id": copilotClient}})
	}
	tool := func(bearer, sid, name string) map[string]any {
		t.Helper()
		return callResult(t, mustRPC(h, bearer, sid, "tools/call", map[string]any{"name": name, "arguments": map[string]any{}}))
	}
	alice, bob, dana, erin := as("alice"), as("bob"), as("dana"), as("erin")
	aliceRun, bobRun, danaRun, erinRun := h.initialize(alice), h.initialize(bob), h.initialize(dana), h.initialize(erin)

	// Before the rule: alice creates and approves; bob approves; dana may not
	// create.
	if res := tool(alice, aliceRun, "erp__create_po"); res["status"] != "executed" {
		t.Fatalf("alice creates: %v", res)
	}
	selfApproved := tool(alice, aliceRun, "erp__approve_po")
	if selfApproved["status"] != "executed" {
		t.Fatalf("alice approves, before the rule: %v", selfApproved)
	}
	if res := tool(bob, bobRun, "erp__approve_po"); res["status"] != "executed" {
		t.Fatalf("bob approves: %v", res)
	}
	if res := tool(dana, danaRun, "erp__create_po"); res["status"] != "denied" || res["rule_id"] != "no-dana" {
		t.Fatalf("dana creates: %v", res)
	}
	// erin approves first and creates after; bob pays in the run he approved in.
	erinApproved := tool(erin, erinRun, "erp__approve_po")
	if res := tool(erin, erinRun, "erp__create_po"); erinApproved["status"] != "executed" || res["status"] != "executed" {
		t.Fatalf("erin approves, then creates: %v %v", erinApproved, res)
	}
	paid := tool(bob, bobRun, "erp__pay_po")
	if paid["status"] != "executed" {
		t.Fatalf("bob pays, before the rule: %v", paid)
	}

	// The rules, rehearsed against that record: each call is judged against
	// what had happened before it, in its own run. Two change: the approval
	// alice made after creating, and the payment bob made in the run that
	// approved. erin's approval does not, because she had created nothing
	// yet when she made it; nor do the creations, bob's approval or dana's
	// refusal.
	var sim struct {
		Rows, Changed int
		Changes       []map[string]any
	}
	h.want(h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": erpStrict}, &sim), 200)
	if sim.Rows != 7 || sim.Changed != 2 || len(sim.Changes) != 2 {
		t.Fatalf("the rehearsal: %+v", sim)
	}
	changed := map[any]string{}
	for _, c := range sim.Changes {
		to := c["to"].(map[string]any)
		changed[c["call_id"]] = fmt.Sprint(to["effect"], " by ", to["rule_id"])
	}
	if changed[selfApproved["call_id"]] != "deny by no-self-approval" || changed[paid["call_id"]] != "require_approval by second-look" {
		t.Fatalf("the changes: %v", changed)
	}

	h.broker.SetEngine(mustEngine(t, erpStrict))
	denied := tool(alice, aliceRun, "erp__approve_po")
	if denied["status"] != "denied" || denied["rule_id"] != "no-self-approval" || !strings.Contains(fmt.Sprint(denied["reason"]), "does not approve") {
		t.Fatalf("alice approves, after creating: %v", denied)
	}
	if res := tool(alice, h.initialize(alice), "erp__approve_po"); res["status"] != "denied" || res["rule_id"] != "no-self-approval" {
		t.Fatalf("alice approves in another run of hers: %v", res)
	}
	if res := tool(bob, bobRun, "erp__approve_po"); res["status"] != "executed" || res["rule_id"] != "approve" {
		t.Fatalf("bob, who created nothing, approves: %v", res)
	}
	// dana's creation was refused: nothing of hers ran, so nothing counts.
	if res := tool(dana, danaRun, "erp__approve_po"); res["status"] != "executed" {
		t.Fatalf("dana, whose creation was refused, approves: %v", res)
	}
	// An agent acting on its own is its own principal: in any run.
	if res := call(h, h.botKey, "erp__create_po", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("the bot creates: %v", res)
	}
	if res := call(h, h.botKey, "erp__approve_po", map[string]any{}); res["status"] != "denied" || res["rule_id"] != "no-self-approval" {
		t.Fatalf("the bot approves, after creating: %v", res)
	}
	if res := call(h, h.rogueKey, "erp__approve_po", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("another agent approves: %v", res)
	}
	// The upstream saw what ran and nothing that was refused.
	if n := countRows(t, h, broker.ActionToolCallRequested, `tool:"erp__approve_po"`); n != 6 {
		t.Fatalf("%d approvals ran, want 6 (alice's and erin's before the rule, bob's two, dana's, the other agent's)", n)
	}

	// The same run: what bob's run approved it pays only with a second
	// human; another run of bob's pays on the rule's word.
	parked := tool(bob, bobRun, "erp__pay_po")
	if parked["status"] != "pending_approval" || parked["rule_id"] != "second-look" {
		t.Fatalf("bob pays in the run that approved: %v", parked)
	}
	if res := tool(bob, h.initialize(bob), "erp__pay_po"); res["status"] != "executed" || res["rule_id"] != "pay" {
		t.Fatalf("bob pays in another run: %v", res)
	}
	// The second human decides. Policy is asked again then, of the same
	// record: the rule still holds, its approver is the one deciding, and
	// the payment runs.
	var fin struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "fiona", "role": "approver", "groups": []string{"finance"}}, &fin), 201)
	var decided map[string]any
	h.want(h.do("POST", "/api/approvals/"+parked["call_id"].(string)+"/approve", fin.Token, map[string]any{"reason": "second look"}, &decided), 200)
	if decided["status"] != "executed" {
		t.Fatalf("the payment, approved: %v", decided)
	}

	// A what-if reads the same record, and writes none.
	freshRun := h.initialize(bob)
	if res := tool(bob, freshRun, "list_targets"); res["status"] != "executed" {
		t.Fatalf("a run in which nothing was approved: %v", res)
	}
	rows := len(mustChain(t, h))
	evaluate := func(body map[string]any) map[string]any {
		t.Helper()
		var v map[string]any
		h.want(h.do("POST", "/api/policy/evaluate", adminKey, body, &v), 200)
		return v
	}
	for name, c := range map[string]struct {
		body         map[string]any
		effect, rule string
	}{
		"alice, who created":          {map[string]any{"agent": "copilot", "user": "alice", "tool": "erp__approve_po"}, "deny", "no-self-approval"},
		"erin, who has created since": {map[string]any{"agent": "copilot", "user": "erin", "tool": "erp__approve_po"}, "deny", "no-self-approval"},
		"frank, who did nothing":      {map[string]any{"agent": "copilot", "user": "frank", "tool": "erp__approve_po"}, "allow", "approve"},
		"the bot, which created":      {map[string]any{"agent": "bot", "tool": "erp__approve_po"}, "deny", "no-self-approval"},
		"bob paying in the run":       {map[string]any{"agent": "copilot", "user": "bob", "tool": "erp__pay_po", "session": bobRun}, "require_approval", "second-look"},
		"bob paying in no run":        {map[string]any{"agent": "copilot", "user": "bob", "tool": "erp__pay_po"}, "allow", "pay"},
		// A run is asked about what ran in it, whoever asks: alice's run
		// approved an order (before the rule), dana's own token's did too.
		"bob paying in a run that approved": {map[string]any{"agent": "copilot", "user": "bob", "tool": "erp__pay_po", "session": aliceRun}, "require_approval", "second-look"},
		"bob paying in a run that did not":  {map[string]any{"agent": "copilot", "user": "bob", "tool": "erp__pay_po", "session": freshRun}, "allow", "pay"},
	} {
		if v := evaluate(c.body); v["effect"] != c.effect || v["rule_id"] != c.rule {
			t.Errorf("what if %s: %v, want %s by %s", name, v, c.effect, c.rule)
		}
	}
	if n := len(mustChain(t, h)); n != rows {
		t.Fatalf("a what-if wrote %d chain rows", n-rows)
	}
}

// targetNamed is a target's id: ids are the store's to choose.
func targetNamed(t *testing.T, h *mcpHarness, name string) int {
	t.Helper()
	var targets []map[string]any
	h.want(h.do("GET", "/api/targets", adminKey, nil, &targets), 200)
	for _, tg := range targets {
		if tg["name"] == name {
			return int(tg["id"].(float64))
		}
	}
	t.Fatalf("no target named %s", name)
	return 0
}

func countRows(t *testing.T, h *mcpHarness, action, contains string) int {
	t.Helper()
	n := 0
	for _, ev := range mustChain(t, h) {
		if ev.Action == action && strings.Contains(ev.Detail, contains) {
			n++
		}
	}
	return n
}

const monitorPolicy = `
rules:
  - id: would-stop-inventory
    tool: list_targets
    monitor: true
    effect: deny
    reason: "a freeze on trial"
  - id: would-park-credentials
    tool: list_credentials
    monitor: true
    effect: require_approval
    approvers: [sre]
  - id: inv
    tool: list_targets
    effect: allow
`

// TestMonitorRuleRecordsAndLetsThrough: a rule on trial. The call it matches
// meets the verdict of the rules after it, and the match is on the trail and
// alerted, naming what the rule would have done. A monitor rule with nothing
// after it lets nothing through, and hides nothing from a listing.
func TestMonitorRuleRecordsAndLetsThrough(t *testing.T) {
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, monitorPolicy, func(o *api.Options) { o.Alerts = rec })
	sid := h.initialize(h.botKey)
	if names := toolNames(mustRPC(h, h.botKey, sid, "tools/list", nil)); !strings.Contains(strings.Join(names, ","), "list_targets") {
		t.Fatalf("a monitor deny hid the tool from the listing: %v", names)
	}
	var ids []string
	for i := 0; i < 2; i++ {
		res := callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}}))
		if res["status"] != "executed" || res["rule_id"] != "inv" {
			t.Fatalf("the call under a monitor rule: %v", res)
		}
		ids = append(ids, res["call_id"].(string))
	}
	for _, id := range ids {
		want := fmt.Sprintf(`rule:"would-stop-inventory" would:deny tool:"list_targets" call:%s session:"%s" owner:"alice" reason:"a freeze on trial"`, id, sid)
		if n := countTrail(t, h.st, "bot", store.ActionPolicyMonitored, want); n != 1 {
			t.Fatalf("%d rows for the match of call %s, want one saying %s", n, id, want)
		}
	}
	seen := 0
	for done := false; !done; {
		select {
		case ev := <-rec.Events:
			if ev.Type == store.ActionPolicyMonitored && ev.Actor == "bot" && strings.Contains(ev.Detail, "would-stop-inventory") {
				seen++
			}
		default:
			done = true
		}
	}
	if seen != 2 {
		t.Fatalf("%d alerts for two matches", seen)
	}
	// A monitor rule that would park, with no rule after it: the call is
	// denied as any call no rule decides, and the match is still recorded.
	res := callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}}))
	if res["status"] != "denied" || res["rule_id"] != nil {
		t.Fatalf("a call only a monitor rule matches: %v", res)
	}
	if n := countTrail(t, h.st, "bot", store.ActionPolicyMonitored, `rule:"would-park-credentials" would:require_approval`); n != 1 {
		t.Fatalf("%d rows for the monitor rule that would park", n)
	}
	if parked, _ := h.st.ListParkedCalls(t.Context(), time.Now().UTC()); len(parked) != 0 {
		t.Fatalf("a monitor rule parked %d calls", len(parked))
	}
	// A call no monitor rule matches leaves no such row.
	if n := trailCount(t, h, store.ActionPolicyMonitored, ""); n != 3 {
		t.Fatalf("%d monitor rows in all, want 3", n)
	}
}

const budgetPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
    budget: { calls: 3, per_minutes: 60 }
  - id: web-creds
    tool: list_credentials
    when: { args.target: web-01 }
    effect: allow
    budget: { calls: 2, per_minutes: 60, of: tool }
  - id: other-creds
    tool: list_credentials
    effect: allow
    budget: { calls: 2, per_minutes: 60, of: tool }
`

// TestRuleBudgets: a rule lets one agent make so many calls in a window and
// refuses the next, on the record and alerted; another agent has its own
// count; a budget of the tool is shared by every rule that carries it; a
// what-if spends nothing; and of twenty calls racing for five, five run.
func TestRuleBudgets(t *testing.T) {
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, budgetPolicy, func(o *api.Options) { o.Alerts = rec })
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", targetNamed(t, h, "db-01")), adminKey, map[string]any{"agent": "bot"}, nil), 201) // beside web-01
	list := func(key string) map[string]any { return call(h, key, "list_targets", map[string]any{}) }

	// A what-if says what the rule's budget is, and takes nothing from it.
	for i := 0; i < 10; i++ {
		var v map[string]any
		h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "bot", "tool": "list_targets"}, &v), 200)
		if b, _ := v["budget"].(map[string]any); v["effect"] != "allow" || b["calls"] != float64(3) || b["per_minutes"] != float64(60) {
			t.Fatalf("the what-if: %v", v)
		}
	}
	for i := 1; i <= 3; i++ {
		if res := list(h.botKey); res["status"] != "executed" || res["rule_id"] != "inv" {
			t.Fatalf("call %d of 3: %v", i, res)
		}
	}
	over := list(h.botKey)
	if over["status"] != "denied" || over["rule_id"] != "inv" || !strings.Contains(fmt.Sprint(over["reason"]), "the budget of rule inv is spent: 3 calls per 60 minutes") {
		t.Fatalf("the fourth call: %v", over)
	}
	want := fmt.Sprintf(`rule:"inv" of:rule tool:"list_targets" call:%s`, over["call_id"])
	if n := countTrail(t, h.st, "bot", store.ActionRuleBudgetExhausted, want); n != 1 || countTrail(t, h.st, "bot", store.ActionRuleBudgetExhausted, "calls:3 per_minutes:60 used:3 until:") != 1 {
		t.Fatalf("the refusal is not on the trail as %s", want)
	}
	if rows := chainOf(t, h, over["call_id"].(string)); len(rows) != 1 || rows[0].Action != broker.ActionToolCallDenied {
		t.Fatalf("the refused call's rows: %v", actionsOf(rows))
	}
	alerted := false
	for done := false; !done; {
		select {
		case ev := <-rec.Events:
			alerted = alerted || ev.Type == store.ActionRuleBudgetExhausted
		default:
			done = true
		}
	}
	if !alerted {
		t.Fatal("a spent budget was not alerted")
	}
	// The count is the agent's: another agent starts at none.
	if res := list(h.rogueKey); res["status"] != "executed" {
		t.Fatalf("another agent under the same rule: %v", res)
	}
	// A refused call spent nothing more: the next is refused the same way.
	if res := list(h.botKey); res["status"] != "denied" {
		t.Fatalf("the fifth call: %v", res)
	}
	if n := countRows(t, h, broker.ActionToolCallRequested, `tool:"list_targets"`); n != 4 {
		t.Fatalf("%d inventory calls ran, want 4 (three of the bot's and one of the other agent's)", n)
	}

	// A budget of the tool: two rules carry it, and share it.
	creds := func(target string) map[string]any {
		return call(h, h.botKey, "list_credentials", map[string]any{"target": target})
	}
	if res := creds("web-01"); res["status"] != "executed" || res["rule_id"] != "web-creds" {
		t.Fatalf("the first call of the tool: %v", res)
	}
	if res := creds("db-01"); res["status"] != "executed" || res["rule_id"] != "other-creds" {
		t.Fatalf("the second, under the other rule: %v", res)
	}
	for _, target := range []string{"web-01", "db-01"} {
		res := creds(target)
		if res["status"] != "denied" || !strings.Contains(fmt.Sprint(res["reason"]), "the budget of tool list_credentials is spent") {
			t.Fatalf("a third call of the tool, on %s: %v", target, res)
		}
	}
	if n := trailCount(t, h, store.ActionRuleBudgetExhausted, "of:tool"); n != 2 {
		t.Fatalf("%d refusals by the tool's budget on the trail", n)
	}
}

// TestBudgetUnderARace: twenty calls at once under a rule that lets five
// through: five run.
func TestBudgetUnderARace(t *testing.T) {
	h := newMCPHarness(t, "rules:\n  - id: inv\n    tool: list_targets\n    effect: allow\n    budget: { calls: 5, per_minutes: 60 }\n")
	sid := h.initialize(h.botKey)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ran, refused := 0, 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
			res := out["result"].(map[string]any)["structuredContent"].(map[string]any)
			mu.Lock()
			defer mu.Unlock()
			switch res["status"] {
			case "executed":
				ran++
			case "denied":
				refused++
			}
		}()
	}
	wg.Wait()
	if ran != 5 || refused != 15 {
		t.Fatalf("%d ran and %d were refused, want 5 and 15", ran, refused)
	}
}

const taintPolicy = `
taint:
  approvers: [sre]
  untrusted: [list_targets]
  privileged: [list_credentials]
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: creds
    tool: list_credentials
    effect: allow
  - id: hand-on
    tool: delegate
    effect: allow
  - id: clean-runs-ask-for-access
    tool: request_access
    when: { caller.run_tainted: "false" }
    effect: allow
`

// TestTaintedRunNeedsAHuman: a run that has executed a tool whose output
// nobody vouches for makes its privileged calls only with a human, whatever
// rule allows them; before that, and in any other run, it makes them on the
// rule's word. The taint is recorded once, shown on the run, read by a rule
// and by a what-if, and holds for a run of the stateless revision too.
func TestTaintedRunNeedsAHuman(t *testing.T) {
	h := newMCPHarness(t, taintPolicy)
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var sre struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "sam", "role": "approver", "groups": []string{"sre"}}, &sre), 201)
	tool := func(sid, name string, args map[string]any) map[string]any {
		t.Helper()
		return callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": name, "arguments": args}))
	}
	web := map[string]any{"target": "web-01"}
	run, other := h.initialize(h.botKey), h.initialize(h.botKey)

	// Clean: the privileged call runs on the rule's word.
	if res := tool(run, "list_credentials", web); res["status"] != "executed" || res["rule_id"] != "creds" {
		t.Fatalf("a privileged call of a clean run: %v", res)
	}
	var seen map[string]any
	h.want(h.do("GET", "/api/runs/"+run, adminKey, nil, &seen), 200)
	if _, tainted := seen["tainted"]; tainted {
		t.Fatalf("a clean run reads as tainted: %v", seen["tainted"])
	}
	// The run reads something untrusted.
	first := tool(run, "list_targets", map[string]any{})
	if first["status"] != "executed" {
		t.Fatalf("the untrusted tool: %v", first)
	}
	if res := tool(run, "list_targets", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("the untrusted tool again: %v", res)
	}
	want := fmt.Sprintf(`tool:"list_targets" call:%s session:"%s" owner:"alice"`, first["call_id"], run)
	if n := countTrail(t, h.st, "bot", store.ActionRunTainted, want); n != 1 || trailCount(t, h, store.ActionRunTainted, "") != 1 {
		t.Fatalf("the taint is not on the trail once, as %s", want)
	}
	h.want(h.do("GET", "/api/runs/"+run, adminKey, nil, &seen), 200)
	if taint, _ := seen["tainted"].(map[string]any); taint["tool"] != "list_targets" || taint["call_id"] != first["call_id"] || taint["agent"] != "bot" {
		t.Fatalf("the run shows its taint as %v", seen["tainted"])
	}

	// From here its privileged calls wait for a human of the taint section.
	parked := tool(run, "list_credentials", web)
	if parked["status"] != "pending_approval" || parked["rule_id"] != "creds" || parked["reason"] != policy.ReasonTainted {
		t.Fatalf("a privileged call of the tainted run: %v", parked)
	}
	callID := parked["call_id"].(string)
	p, err := h.st.GetParkedCall(t.Context(), callID)
	if err != nil || strings.Join(p.Approvers, ",") != "sre" {
		t.Fatalf("the parked call's approvers: %+v %v", p, err)
	}
	if res := tool(run, "delegate", map[string]any{"agent": "rogue", "minutes": 5, "tools": []string{"list_targets"}}); res["status"] != "pending_approval" || res["reason"] != policy.ReasonTainted {
		t.Fatalf("the tainted run handing its authority on: %v", res)
	}
	// A rule reads the taint: this run matches no request_access rule.
	access := map[string]any{"target": "web-01", "minutes": 5, "justification": "follow-up"}
	if res := tool(run, "request_access", access); res["status"] != "denied" || res["rule_id"] != nil {
		t.Fatalf("request_access in the tainted run: %v", res)
	}
	// What is not privileged goes on as before.
	if res := tool(run, "list_targets", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("an unprivileged call of the tainted run: %v", res)
	}

	// Another run of the same agent is clean.
	if res := tool(other, "list_credentials", web); res["status"] != "executed" {
		t.Fatalf("a privileged call of another run: %v", res)
	}
	if res := tool(other, "request_access", access); res["status"] != "executed" {
		t.Fatalf("request_access in a clean run: %v", res)
	}

	// The human of the taint section decides, policy is asked again and
	// still wants one, and the call runs.
	var decided map[string]any
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", sre.Token, map[string]any{"reason": "read it"}, &decided), 200)
	if decided["status"] != "executed" {
		t.Fatalf("decided: %v", decided)
	}
	rows := chainOf(t, h, callID)
	if got := actionsOf(rows); got != strings.Join([]string{broker.ActionToolCallPending, broker.ActionApprovalGranted, broker.ActionToolCallRequested, broker.ActionToolCallExecuted}, " ") {
		t.Fatalf("rows of the parked call: %s", got)
	}

	// The least policy PAMvMCP proposes from this record keeps the taint
	// section: without it the proposal would let a tainted run through.
	var proposed map[string]any
	h.want(h.do("GET", "/api/activity/policy", adminKey, nil, &proposed), 200)
	if text := fmt.Sprint(proposed["policy"]); !strings.Contains(text, "taint:") || !strings.Contains(text, "privileged:") || !strings.Contains(text, "- list_credentials") {
		t.Fatalf("the proposed policy:\n%s", text)
	}

	// A what-if in the run, and outside it.
	evaluate := func(body map[string]any) map[string]any {
		t.Helper()
		var v map[string]any
		h.want(h.do("POST", "/api/policy/evaluate", adminKey, body, &v), 200)
		return v
	}
	if v := evaluate(map[string]any{"agent": "bot", "tool": "list_credentials", "args": web, "session": run}); v["effect"] != "require_approval" || v["tainted"] != true || v["rule_id"] != "creds" {
		t.Fatalf("what if, in the tainted run: %v", v)
	}
	if v := evaluate(map[string]any{"agent": "bot", "tool": "list_credentials", "args": web, "session": other}); v["effect"] != "allow" || v["tainted"] != nil {
		t.Fatalf("what if, in the clean run: %v", v)
	}
	if v := evaluate(map[string]any{"agent": "bot", "tool": "list_credentials", "args": web}); v["effect"] != "allow" {
		t.Fatalf("what if, in no run: %v", v)
	}

	// A run of the stateless revision is a run: tainted the same way.
	modernCall := func(name string, args map[string]any) map[string]any {
		t.Helper()
		status, out := modern(h, modernMsg{key: h.rogueKey, method: "tools/call", params: map[string]any{"name": name, "arguments": args}})
		if status != 200 {
			t.Fatalf("a modern call: %d %v", status, out)
		}
		return callResult(t, out)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", targetNamed(t, h, "web-01")), adminKey, map[string]any{"agent": "rogue"}, nil), 201)
	if res := modernCall("list_credentials", web); res["status"] != "executed" {
		t.Fatalf("a privileged modern call, clean: %v", res)
	}
	if res := modernCall("list_targets", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("the untrusted tool, modern: %v", res)
	}
	if res := modernCall("list_credentials", web); res["status"] != "pending_approval" || res["reason"] != policy.ReasonTainted {
		t.Fatalf("a privileged modern call, tainted: %v", res)
	}
}
