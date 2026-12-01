package activity

import (
	"strings"
	"testing"

	"github.com/morandeirachema/pamvmcp/internal/policy"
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
