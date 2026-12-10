package api_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/policy"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/alert"
)

// Phase 59 — what each agent uses, and the least that would do.

const activityPolicy = `
rules:
  - id: reads
    tool: ssh_exec
    when: { args.command: uptime }
    effect: allow
  - id: changes
    tool: ssh_exec
    when: { args.target: prd }
    effect: require_approval
    approvers: [sre-oncall]
  - id: inv
    tool: list_targets
    effect: allow
  - id: never-used
    tool: db_query
    effect: allow
`

type activityAgent struct {
	Agent     string   `json:"agent"`
	Calls     int      `json:"calls"`
	Privilege string   `json:"privilege"`
	MayCall   []string `json:"may_call"`
	Unused    []string `json:"unused_tools"`
	Uses      []struct {
		User, Target, Tool, Rule, Outcome string
		Calls, Approved                   int
	} `json:"uses"`
}

type activityResponse struct {
	Calls  int             `json:"calls"`
	Agents []activityAgent `json:"agents"`
}

// addTarget adds a target on the rig's host, with its password, granted to bot.
func addTarget(t *testing.T, r *parkedRig, name string) {
	t.Helper()
	var tgt map[string]any
	r.want(r.do("POST", "/api/targets", adminKey, map[string]any{"name": name, "host": r.ssh.Host, "port": r.ssh.Port}, &tgt), 201)
	id := int(tgt["id"].(float64))
	r.want(r.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	r.want(r.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
}

func agentIn(t *testing.T, res activityResponse, name string) activityAgent {
	t.Helper()
	for _, a := range res.Agents {
		if a.Agent == name {
			return a
		}
	}
	t.Fatalf("%s is not on the map: %+v", name, res.Agents)
	return activityAgent{}
}

// recordActivity makes bot's and rogue's calls: two reads on prd, a change on
// prd approved by bob, a call no rule allows, an inventory; rogue's inventory.
func recordActivity(t *testing.T, r *parkedRig) {
	t.Helper()
	for i := 0; i < 2; i++ {
		if res := r.tool(r.botKey, r.sid, "ssh_exec", map[string]any{"target": "prd", "command": "uptime"}); res["status"] != "executed" {
			t.Fatalf("a read: %v", res)
		}
	}
	token, id := r.park("systemctl restart nginx")
	r.want(r.do("POST", "/api/approvals/"+id+"/approve", r.bob, map[string]any{"reason": "ok"}, nil), 200)
	if res := r.tool(r.botKey, r.sid, "collect_result", map[string]any{"resume_token": token}); res["status"] != "executed" {
		t.Fatalf("the change: %v", res)
	}
	if res := r.tool(r.botKey, r.sid, "ssh_exec", map[string]any{"target": "dev", "command": "hostname"}); res["status"] != "denied" {
		t.Fatalf("a call no rule allows: %v", res)
	}
	if res := r.tool(r.botKey, r.sid, "list_targets", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("bot's inventory: %v", res)
	}
	if res := r.tool(r.rogueKey, r.initialize(r.rogueKey), "list_targets", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("rogue's inventory: %v", res)
	}
}

// TestActivityMap: the map counts each call once, by agent, target, tool,
// rule and outcome, exactly as the chain holds them; it names what each agent
// may call, what it did not, and the most it can reach.
func TestActivityMap(t *testing.T) {
	r := newParkedRigWith(t, activityPolicy, func(o *api.Options) { o.AdminMCP = true })
	recordActivity(t, r)
	var auditor struct {
		Token string `json:"token"`
	}
	r.want(r.do("POST", "/api/users", adminKey, map[string]any{"username": "audrey", "role": "auditor"}, &auditor), 201)
	var res activityResponse
	r.want(r.do("GET", "/api/activity", auditor.Token, nil, &res), 200)

	bot := agentIn(t, res, "bot")
	want := map[string]int{ // target|tool|rule|outcome -> calls
		"dev|ssh_exec||denied":          1,
		"prd|ssh_exec|changes|executed": 1,
		"prd|ssh_exec|reads|executed":   2,
		"|list_targets|inv|executed":    1,
	}
	if len(bot.Uses) != len(want) || bot.Calls != 5 {
		t.Fatalf("bot's uses: %+v", bot)
	}
	for _, u := range bot.Uses {
		k := u.Target + "|" + u.Tool + "|" + u.Rule + "|" + u.Outcome
		if want[k] != u.Calls || (u.Rule == "changes") != (u.Approved == 1) {
			t.Fatalf("bot's use %s: %+v", k, u)
		}
	}
	// Exactly what the chain holds: every executed row of bot's is counted.
	executed := 0
	for _, ev := range mustChain(t, r.mcpHarness) {
		if ev.Actor == "bot" && ev.Action == broker.ActionToolCallExecuted {
			executed++
		}
	}
	if executed != 4 {
		t.Fatalf("the chain holds %d executed calls of bot's, the map 4", executed)
	}
	// What each may reach: bot holds grants and may run commands; rogue
	// holds none, so ssh_exec and db_query are out of its reach.
	if bot.Privilege != api.PrivilegeHighest || strings.Join(bot.Unused, ",") != "db_query" {
		t.Fatalf("bot: %s, unused %v, may call %v", bot.Privilege, bot.Unused, bot.MayCall)
	}
	rogue := agentIn(t, res, "rogue")
	if rogue.Privilege != api.PrivilegeLow || rogue.Calls != 1 || !strings.Contains(strings.Join(rogue.Unused, ","), "ssh_exec") {
		t.Fatalf("rogue: %+v", rogue)
	}
	if res.Calls != 6 {
		t.Fatalf("%d calls on the map", res.Calls)
	}
	// The same map through the administration MCP door.
	sc, msg := r.adminCall(adminKey, r.adminInit(adminKey), "pam___activity", nil)
	if msg != "" || sc.(map[string]any)["calls"] != float64(6) {
		t.Fatalf("pam___activity: %v %q", sc, msg)
	}
	// A period that excludes them shows nobody busy; bad periods are refused.
	var none activityResponse
	until := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	r.want(r.do("GET", "/api/activity?until="+until, adminKey, nil, &none), 200)
	if none.Calls != 0 || agentIn(t, none, "bot").Calls != 0 {
		t.Fatalf("an earlier period: %+v", none)
	}
	for _, q := range []string{"?since=yesterday", "?until=x", "?since=2026-12-01T00:00:00Z&until=2026-11-01T00:00:00Z", "?since=2020-01-01T00:00:00Z&until=2026-01-01T00:00:00Z"} {
		r.want(r.do("GET", "/api/activity"+q, adminKey, nil, nil), 400)
	}
}

// TestLeastPolicy: the proposal, rehearsed on the same record, changes no
// recorded decision; it refuses what was never done, never allows what the
// policy in force would not, and is not applied.
func TestLeastPolicy(t *testing.T) {
	r := newParkedRigWith(t, activityPolicy, nil)
	recordActivity(t, r)
	var out struct {
		Policy    string `json:"policy"`
		Calls     int    `json:"calls"`
		Narrowed  int    `json:"narrowed"`
		Refused   int    `json:"refused"`
		Rehearsal struct {
			Rows, Changed int
			Unmatched     []string `json:"unmatched_rules"`
		} `json:"rehearsal"`
	}
	r.want(r.do("GET", "/api/activity/policy", adminKey, nil, &out), 200)
	if out.Calls != 5 || out.Narrowed != 3 || out.Refused != 1 || !strings.HasPrefix(out.Policy, "# The narrowest policy") {
		t.Fatalf("the proposal: %+v", out)
	}
	if out.Rehearsal.Rows == 0 || out.Rehearsal.Changed != 0 {
		t.Fatalf("rehearsed on the record it was written from: %+v", out.Rehearsal)
	}
	cand, err := policy.Load(strings.NewReader(out.Policy))
	if err != nil {
		t.Fatal(err)
	}
	bot := policy.Caller{Agent: "bot"}
	for name, c := range map[string]struct {
		caller policy.Caller
		tool   string
		args   map[string]any
	}{
		"a read on a target bot never read":      {bot, "ssh_exec", map[string]any{"target": "web-01", "command": "uptime"}},
		"another agent's read on prd":            {policy.Caller{Agent: "rogue"}, "ssh_exec", map[string]any{"target": "prd", "command": "uptime"}},
		"a query nobody ever ran":                {bot, "db_query", map[string]any{"target": "prd", "sql": "select 1"}},
		"a change on a target bot never changed": {bot, "ssh_exec", map[string]any{"target": "web-01", "command": "reboot"}},
	} {
		if d := cand.Evaluate(c.caller, c.tool, c.args); d.Effect != policy.EffectDeny {
			t.Fatalf("%s: the proposal says %s (%s)", name, d.Effect, d.RuleID)
		}
	}
	if d := cand.Evaluate(bot, "ssh_exec", map[string]any{"target": "prd", "command": "systemctl restart nginx"}); d.Effect != policy.EffectRequireApproval || d.Approvers[0] != "sre-oncall" {
		t.Fatalf("the recorded change: %+v", d)
	}
	// Nothing applied: the policy in force still allows what it allowed.
	addTarget(t, r, "stg")
	if res := r.tool(r.botKey, r.sid, "ssh_exec", map[string]any{"target": "stg", "command": "uptime"}); res["status"] != "executed" || res["rule_id"] != "reads" {
		t.Fatalf("after the proposal, the policy in force: %v", res)
	}
}

// TestUsageFindings: a rule no call matched and an agent's tools it did not
// call are findings; a certification hides one; revoking either is the
// policy file's to do (409).
func TestUsageFindings(t *testing.T) {
	r := newParkedRigWith(t, activityPolicy, nil)
	recordActivity(t, r)
	var rl reviewList
	r.want(r.do("GET", "/api/reviews", adminKey, nil, &rl), 200)
	ru := findingNamed(rl.Findings, "rule_unmatched", "rule never-used")
	if ru == nil || !strings.Contains(ru.Evidence, "no call matched rule never-used (db_query, allow) in 30 days") {
		t.Fatalf("the rule nobody matched: %+v", rl.Findings)
	}
	for _, used := range []string{"reads", "changes", "inv"} {
		if findingNamed(rl.Findings, "rule_unmatched", "rule "+used) != nil {
			t.Fatalf("rule %s, which calls matched, is a finding", used)
		}
	}
	k, _ := r.st.GetAgentKeyByName(t.Context(), "bot")
	if tu := findingOf(rl.Findings, "tool_unused", k.ID); tu == nil || !strings.Contains(tu.Evidence, "may call db_query; did not") {
		t.Fatalf("bot's unused tools: %+v", rl.Findings)
	}
	path := fmt.Sprintf("/api/reviews/rule_unmatched/%d", ru.ID)
	r.want(r.do("POST", path+"/revoke", adminKey, nil, nil), 409)
	r.want(r.do("POST", path+"/certify", adminKey, map[string]any{"note": "kept for the quarter-end close"}, nil), 200)
	r.want(r.do("GET", "/api/reviews", adminKey, nil, &rl), 200)
	if findingNamed(rl.Findings, "rule_unmatched", "rule never-used") != nil || rl.Certified != 1 {
		t.Fatalf("after certifying: %+v", rl)
	}
}

// TestFirstUse: past its learning period, an agent's first call of a tool on
// a target is recorded and scored, once; within it, it is a baseline and
// records nothing.
func TestFirstUse(t *testing.T) {
	learned := newParkedRigWith(t, activityPolicy, func(o *api.Options) { o.UsageLearning = time.Nanosecond })
	addTarget(t, learned, "stg")
	uptime := func(r *parkedRig, target string) {
		t.Helper()
		if res := r.tool(r.botKey, r.sid, "ssh_exec", map[string]any{"target": target, "command": "uptime"}); res["status"] != "executed" {
			t.Fatalf("uptime on %s: %v", target, res)
		}
	}
	// The first call PAMvMCP ever sees execute is when it began keeping
	// usage: within any learning period, so it is a baseline.
	if res := learned.tool(learned.botKey, learned.sid, "list_targets", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("the first call: %v", res)
	}
	uptime(learned, "prd")
	uptime(learned, "prd")
	uptime(learned, "stg")
	if n := trailCount(t, learned.mcpHarness, store.ActionAgentFirstUse, ""); n != 2 {
		t.Fatalf("%d first uses recorded for two (tool, target) pairs", n)
	}
	if n := trailCount(t, learned.mcpHarness, store.ActionAgentFirstUse, `agent:bot tool:"ssh_exec" target:"stg"`); n != 1 {
		t.Fatal("the first use on stg is not recorded as such")
	}
	var risk []map[string]any
	learned.want(learned.do("GET", "/api/risk", adminKey, nil, &risk), 200)
	for _, rep := range risk {
		if rep["agent"] == "bot" && fmt.Sprint(rep["score"]) != "12" { // 2 first uses × 6 (the one engine)
			t.Fatalf("bot's risk after two first uses: %v", rep)
		}
	}
	learning := newParkedRigWith(t, activityPolicy, nil)
	uptime(learning, "prd")
	if n := trailCount(t, learning.mcpHarness, store.ActionAgentFirstUse, ""); n != 0 {
		t.Fatalf("%d first uses recorded within the learning period", n)
	}
	if u, err := learning.st.ListUsage(t.Context(), "bot"); err != nil || len(u) != 1 || u[0].Target != "prd" || u[0].Calls != 1 {
		t.Fatalf("the use is kept all the same: %+v %v", u, err)
	}
}

// TestIdleAgents: an agent unused past the notice threshold is recorded idle
// and alerted once; past the disable threshold it is disabled once, and a
// human who enables it is not overruled until it is used and idles again;
// replicas sweeping together act once.
func TestIdleAgents(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	ctx := context.Background()
	rec := alert.NewRecorder()
	day := 24 * time.Hour
	notice, disable := 60*day, 90*day
	now := time.Now().UTC()
	sweep := func(at time.Time) api.IdleSweep {
		t.Helper()
		res, err := api.SweepIdleAgents(ctx, h.st, rec, notice, disable, at)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := sweep(now.Add(59 * day)); res.Noticed+res.Disabled != 0 {
		t.Fatalf("before the notice: %+v", res)
	}
	// Four replicas at once, each reading an agent's idleness before any
	// writes it: bot and rogue are noticed once each.
	together := &readTogether{Store: h.st, n: 4, seen: map[string]int{}, gate: map[string]chan struct{}{}}
	var wg sync.WaitGroup
	results := make(chan api.IdleSweep, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := api.SweepIdleAgents(ctx, together, rec, notice, disable, now.Add(61*day))
			if err != nil {
				t.Error(err)
			}
			results <- res
		}()
	}
	wg.Wait()
	close(results)
	noticed := 0
	for res := range results {
		noticed += res.Noticed
	}
	if noticed != 2 || trailCount(t, h, store.ActionAgentIdle, "agent:bot") != 1 || trailCount(t, h, store.ActionAgentIdle, " idle_days:61 ") != 2 || trailCount(t, h, store.ActionAgentIdle, "disable_in_days:") != 2 {
		t.Fatalf("%d notices from four sweeps", noticed)
	}
	if res := sweep(now.Add(62 * day)); res.Noticed != 0 {
		t.Fatalf("noticed twice: %+v", res)
	}
	if res := sweep(now.Add(91 * day)); res.Disabled != 2 {
		t.Fatalf("past the disable threshold: %+v", res)
	}
	bot, _ := h.st.GetAgentKeyByName(ctx, "bot")
	if !bot.Disabled || trailCount(t, h, "agent.disable", "agent:bot id:") != 1 || trailCount(t, h, "agent.disable", "reason:idle") != 2 {
		t.Fatalf("bot after the disable threshold: %+v", bot)
	}
	// A human enables it: the same stretch is not acted on again.
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/enable", bot.ID), adminKey, nil, nil), 200)
	if res := sweep(now.Add(120 * day)); res.Disabled != 0 {
		t.Fatalf("a human's enable overruled: %+v", res)
	}
	// Used, then idle again: a new stretch, noticed again.
	if err := h.st.TouchAgentKey(ctx, bot.ID, now.Add(121*day)); err != nil {
		t.Fatal(err)
	}
	if res := sweep(now.Add(182 * day)); res.Noticed != 1 {
		t.Fatalf("a new stretch of idleness: %+v", res)
	}
	if len(rec.Events) < 5 {
		t.Fatalf("%d alerts", len(rec.Events))
	}
}

// readTogether is a store whose idleness settings every sweeper reads before
// any of them writes one: the race the compare-and-swap settles.
type readTogether struct {
	store.Store
	n    int
	mu   sync.Mutex
	seen map[string]int
	gate map[string]chan struct{}
}

func (r *readTogether) GetSetting(ctx context.Context, key string) (string, error) {
	v, err := r.Store.GetSetting(ctx, key)
	if !strings.HasPrefix(key, "agent.idle.") {
		return v, err
	}
	r.mu.Lock()
	if r.gate[key] == nil {
		r.gate[key] = make(chan struct{})
	}
	r.seen[key]++
	ch := r.gate[key]
	if r.seen[key] == r.n {
		close(ch)
	}
	r.mu.Unlock()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
	}
	return v, err
}
