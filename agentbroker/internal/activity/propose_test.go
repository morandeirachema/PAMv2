package activity

import (
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
)

const livePolicy = `
rules:
  - id: no-wipe
    tool: ssh_exec
    when: { args.command: { in: ["rm -rf /"] } }
    effect: deny
  - id: reboots
    tool: ssh_exec
    when: { args.command: reboot }
    effect: require_approval
    approvers: [sre]
  - id: commands
    tool: ssh_exec
    effect: allow
  - id: inv
    tool: list_targets
    effect: allow
  - id: queries
    tool: db_query
    effect: allow
`

// permissiveness orders decisions: allow > require_approval > deny.
func permissiveness(e policy.Effect) int {
	switch e {
	case policy.EffectAllow:
		return 2
	case policy.EffectRequireApproval:
		return 1
	}
	return 0
}

// TestPropose: the proposal keeps every recorded call's decision, allows
// nothing the policy in force would not (a grid of calls, recorded or not),
// refuses what was never done, and loads as a policy.
func TestPropose(t *testing.T) {
	live, err := policy.Load(strings.NewReader(livePolicy))
	if err != nil {
		t.Fatal(err)
	}
	m := &Map{Agents: []Agent{
		{Agent: "bot", Uses: []Use{
			{Target: "prd", Tool: "ssh_exec", Rule: "commands", Outcome: Executed, Calls: 3},
			{Target: "stg", Tool: "ssh_exec", Rule: "commands", Outcome: Executed, Calls: 1},
			{Target: "prd", Tool: "ssh_exec", Rule: "reboots", Outcome: Executed, Calls: 1, Approved: 1},
			{Tool: "list_targets", Rule: "inv", Outcome: Executed, Calls: 2},
			{Target: "dbx", Tool: "db_query", Rule: "queries", Outcome: Denied, Calls: 1},
		}},
		{Agent: "rogue", Uses: []Use{{Target: "prd", Tool: "ssh_exec", Rule: "reboots", Outcome: Denied, Calls: 1}}},
	}}
	p := Propose(m, live.Rules())
	if p.Calls != 7 || p.Narrowed != 3 || p.Refused != 1 {
		t.Fatalf("written from %d calls, %d rules narrowed, %d refused", p.Calls, p.Narrowed, p.Refused)
	}
	text, err := p.YAML("proposed\nnever applied")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, "# proposed\n# never applied\n") {
		t.Fatalf("header: %q", text[:40])
	}
	cand, err := policy.Load(strings.NewReader(text))
	if err != nil {
		t.Fatalf("the proposal does not load: %v\n%s", err, text)
	}
	type call struct {
		agent, tool, target, command string
		recorded                     bool
	}
	var grid []call
	for _, agent := range []string{"bot", "rogue"} {
		for _, target := range []string{"prd", "stg", "dev"} {
			for _, command := range []string{"uptime", "reboot", "rm -rf /"} {
				grid = append(grid, call{agent, "ssh_exec", target, command, false})
			}
			grid = append(grid, call{agent, "db_query", target, "", false})
		}
		grid = append(grid, call{agent, "list_targets", "", "", false})
	}
	recorded := map[call]bool{
		{"bot", "ssh_exec", "prd", "uptime", false}: true,
		{"bot", "ssh_exec", "stg", "uptime", false}: true,
		{"bot", "ssh_exec", "prd", "reboot", false}: true,
		{"bot", "list_targets", "", "", false}:      true,
	}
	for _, c := range grid {
		args := map[string]any{}
		if c.target != "" {
			args["target"] = c.target
		}
		if c.command != "" {
			args["command"] = c.command
		}
		caller := policy.Caller{Agent: c.agent}
		was, now := live.Evaluate(caller, c.tool, args), cand.Evaluate(caller, c.tool, args)
		if permissiveness(now.Effect) > permissiveness(was.Effect) {
			t.Errorf("%+v: the proposal says %s where the policy in force says %s", c, now.Effect, was.Effect)
		}
		if recorded[c] && (now.Effect != was.Effect || strings.Join(now.Approvers, ",") != strings.Join(was.Approvers, ",")) {
			t.Errorf("recorded %+v: the proposal says %s %v, the policy in force %s %v", c, now.Effect, now.Approvers, was.Effect, was.Approvers)
		}
		if !recorded[c] && now.Effect != policy.EffectDeny {
			t.Errorf("never done, %+v: the proposal says %s", c, now.Effect)
		}
	}
}

// TestProposeCarriesPolicyAcrossCalls (Phase 64): what the policy in force
// says across calls is in the proposal as it was, because leaving it out
// would allow more: the taint section, a monitor rule untouched, `after` on
// its rule and on the refusals written from it, a budget on the one rule its
// rule narrows to, and a budgeted rule over every tool kept whole.
func TestProposeCarriesPolicyAcrossCalls(t *testing.T) {
	const doc = `
taint:
  approvers: [sre]
  untrusted: [http_call]
  privileged: [ssh_exec]
rules:
  - id: trial
    tool: ssh_exec
    monitor: true
    effect: deny
  - id: trial-park
    tool: ssh_exec
    monitor: true
    effect: require_approval
    approvers: [sre]
  - id: no-self-approval
    tool: approve_po
    after: { tool: create_po, same: user, within_minutes: 60 }
    effect: deny
  - id: second-look
    tool: pay_po
    after: { tool: approve_po, same: run, within_minutes: 30 }
    effect: require_approval
    approvers: [finance]
  - id: restarts
    tool: ssh_exec
    effect: allow
    budget: { calls: 5, per_minutes: 60 }
  - id: anything
    effect: allow
    budget: { calls: 100, per_minutes: 1440 }
`
	live, err := policy.Load(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	m := &Map{Agents: []Agent{{Agent: "bot", Uses: []Use{
		{Target: "prd", Tool: "ssh_exec", Rule: "restarts", Outcome: Executed, Calls: 2},
		{Tool: "pay_po", Rule: "second-look", Outcome: Executed, Calls: 1, Approved: 1},
		{Tool: "list_targets", Rule: "anything", Outcome: Executed, Calls: 4},
	}}}}
	p := Propose(m, live.Rules())
	p.Taint = live.Taint()
	text, err := p.YAML("proposed")
	if err != nil {
		t.Fatal(err)
	}
	cand, err := policy.Load(strings.NewReader(text))
	if err != nil {
		t.Fatalf("the proposal does not load: %v\n%s", err, text)
	}
	if taint := cand.Taint(); taint == nil || strings.Join(taint.Approvers, ",") != "sre" || !cand.Privileged("ssh_exec") || !cand.UntrustedOutput("http_call") {
		t.Fatalf("the proposal's taint section: %+v\n%s", taint, text)
	}
	byID := map[string]policy.Rule{}
	for _, r := range cand.Rules() {
		byID[r.ID] = r
	}
	if r, ok := byID["trial"]; !ok || !r.Monitor || r.Effect != policy.EffectDeny {
		t.Fatalf("the monitor rule: %+v\n%s", r, text)
	}
	// A monitor rule lets nothing run because it decides nothing, not because
	// nothing used it: one that would park is not turned into a refusal.
	if r, ok := byID["trial-park"]; !ok || !r.Monitor || r.Effect != policy.EffectRequireApproval || strings.Join(r.Approvers, ",") != "sre" {
		t.Fatalf("the monitor rule that would park: %+v\n%s", r, text)
	}
	for _, id := range []string{"trial-unused", "trial-park-unused", "trial-park-else"} {
		if _, refused := byID[id]; refused {
			t.Fatalf("a monitor rule was read as one that let nothing run (%s):\n%s", id, text)
		}
	}
	if r := byID["no-self-approval"]; r.After == nil || *r.After != (policy.After{Tool: "create_po", Same: "user", WithinMinutes: 60}) {
		t.Fatalf("after on a deny: %+v", r)
	}
	narrowed, guard := byID["second-look-least-pay-po"], byID["second-look-else"]
	for name, r := range map[string]policy.Rule{"the narrowed rule": narrowed, "the refusal after it": guard} {
		if r.After == nil || r.After.Tool != "approve_po" || r.After.Same != "run" || r.After.WithinMinutes != 30 {
			t.Fatalf("%s lost its after: %+v\n%s", name, r, text)
		}
	}
	if narrowed.Effect != policy.EffectRequireApproval || guard.Effect != policy.EffectDeny || guard.Budget != nil {
		t.Fatalf("second-look narrowed to %+v and %+v", narrowed, guard)
	}
	least := byID["restarts-least-ssh-exec"]
	if least.Budget == nil || *least.Budget != (policy.Budget{Calls: 5, PerMinutes: 60}) || strings.Join(least.Agents, ",") != "bot" {
		t.Fatalf("the budgeted rule, narrowed: %+v\n%s", least, text)
	}
	if byID["restarts-else"].Budget != nil {
		t.Fatalf("a refusal carries a budget: %+v", byID["restarts-else"])
	}
	// The budget over every tool is not split: the rule is kept whole.
	whole, kept := byID["anything"]
	if !kept || whole.Tool != "" || whole.Budget == nil || whole.Budget.Calls != 100 || len(whole.Agents) != 0 {
		t.Fatalf("the budgeted rule over every tool: %+v\n%s", whole, text)
	}
	for id := range byID {
		if strings.HasPrefix(id, "anything-") {
			t.Fatalf("the budget over every tool was split into %s:\n%s", id, text)
		}
	}
	// Never wider: with the record read the same way, the proposal decides
	// as the policy in force does or refuses.
	facts := policy.Facts{Happened: func(tool, same string, _ time.Time) (bool, error) { return tool == "approve_po" && same == "run", nil }}
	for _, c := range []struct {
		tool    string
		args    map[string]any
		tainted bool
	}{
		{"ssh_exec", map[string]any{"target": "prd"}, false}, {"ssh_exec", map[string]any{"target": "prd"}, true},
		{"ssh_exec", map[string]any{"target": "stg"}, false}, {"pay_po", nil, false}, {"approve_po", nil, false},
		{"list_targets", nil, false}, {"http_call", nil, false}, {"db_query", nil, true},
	} {
		caller := policy.Caller{Agent: "bot", RunTainted: c.tainted}
		was, now := live.Decide(caller, c.tool, c.args, facts), cand.Decide(caller, c.tool, c.args, facts)
		if now.Effect != policy.EffectDeny && (now.Effect != was.Effect || now.Tainted != was.Tainted || strings.Join(now.Approvers, ",") != strings.Join(was.Approvers, ",")) {
			t.Errorf("%s %v (tainted %v): the policy in force says %s, the proposal %s", c.tool, c.args, c.tainted, was.Effect, now.Effect)
		}
	}
}
