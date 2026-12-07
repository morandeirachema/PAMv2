package policy

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const acrossPolicy = `
taint:
  approvers: [sre-oncall]
  untrusted: [http_call]
  trusted: [wiki__search]
  privileged: [ssh_exec, db_query]
rules:
  - id: would-freeze
    tool: ssh_exec
    when: { args.command: "systemctl restart nginx" }
    monitor: true
    effect: deny
    reason: "a freeze we are thinking of"
  - id: no-self-approval
    tool: approve_po
    after: { tool: create_po, same: user, within_minutes: 1440 }
    effect: deny
    reason: "whoever created an order does not approve one"
  - id: second-look
    tool: pay_po
    after: { tool: approve_po, same: run, within_minutes: 60 }
    effect: require_approval
    approvers: [finance]
  - id: po
    tool: approve_po
    effect: allow
  - id: pay
    tool: pay_po
    effect: allow
  - id: create
    tool: create_po
    effect: allow
  - id: restarts
    tool: ssh_exec
    when: { args.command: "systemctl restart nginx" }
    effect: allow
    budget: { calls: 2, per_minutes: 60 }
  - id: tainted-reads-need-nobody
    tool: db_query
    when: { caller.run_tainted: "false" }
    effect: allow
    budget: { calls: 100, per_minutes: 1440, of: tool }
  - id: shell
    tool: ssh_exec
    effect: allow
  - id: handoff
    tool: delegate
    effect: allow
  - id: fetch
    tool: http_call
    effect: allow
`

// happened answers from a table of "tool same", and records what it was asked.
type happened struct {
	did   map[string]bool
	asked []string
	since []time.Time
	err   error
}

func (h *happened) facts(now time.Time) Facts {
	return Facts{Now: now, Happened: func(tool, same string, since time.Time) (bool, error) {
		h.asked = append(h.asked, tool+" "+same)
		h.since = append(h.since, since)
		return h.did[tool+" "+same], h.err
	}}
}

// TestSeparationOfDuties: a rule with `after` matches only when the earlier
// call happened, in the scope and the window it names; otherwise the call
// goes on to the rules after it. A record that cannot be read, or is not
// there to read, refuses the call the rule would have judged.
func TestSeparationOfDuties(t *testing.T) {
	e, err := Load(strings.NewReader(acrossPolicy))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	c := Caller{Agent: "buyer", User: "alice"}

	h := &happened{did: map[string]bool{}}
	if d := e.Decide(c, "approve_po", nil, h.facts(now)); d.Effect != EffectAllow || d.RuleID != "po" {
		t.Fatalf("nothing happened before: %+v", d)
	}
	if len(h.asked) != 1 || h.asked[0] != "create_po user" || !h.since[0].Equal(now.Add(-24*time.Hour)) {
		t.Fatalf("the record was asked %v since %v", h.asked, h.since)
	}
	h = &happened{did: map[string]bool{"create_po user": true}}
	if d := e.Decide(c, "approve_po", nil, h.facts(now)); d.Effect != EffectDeny || d.RuleID != "no-self-approval" || !strings.Contains(d.Reason, "does not approve") {
		t.Fatalf("after creating one: %+v", d)
	}
	// The scope is the rule's: what happened in the run is not asked of a
	// rule about the person, nor the reverse.
	h = &happened{did: map[string]bool{"create_po run": true, "approve_po user": true}}
	if d := e.Decide(c, "approve_po", nil, h.facts(now)); d.Effect != EffectAllow {
		t.Fatalf("a rule about the person, answered about the run: %+v", d)
	}
	if d := e.Decide(c, "pay_po", nil, h.facts(now)); d.Effect != EffectAllow || d.RuleID != "pay" {
		t.Fatalf("a rule about the run, answered about the person: %+v", d)
	}
	h = &happened{did: map[string]bool{"approve_po run": true}}
	if d := e.Decide(c, "pay_po", nil, h.facts(now)); d.Effect != EffectRequireApproval || d.RuleID != "second-look" || len(d.Approvers) != 1 || d.Approvers[0] != "finance" {
		t.Fatalf("paying what the run approved: %+v", d)
	}
	if !h.since[len(h.since)-1].Equal(now.Add(-time.Hour)) {
		t.Fatalf("the window asked about: %v", h.since)
	}
	// A tool no such rule names asks the record nothing.
	h = &happened{did: map[string]bool{}}
	if d := e.Decide(c, "create_po", nil, h.facts(now)); d.Effect != EffectAllow || len(h.asked) != 0 {
		t.Fatalf("create_po: %+v, asked %v", d, h.asked)
	}

	// No record, or one that fails: the call is refused, under the rule that
	// asked, and never falls through to the allow below it.
	for name, f := range map[string]Facts{
		"no record":     {},
		"a failed read": (&happened{err: errors.New("store down")}).facts(now),
	} {
		d := e.Decide(c, "approve_po", nil, f)
		if d.Effect != EffectDeny || d.RuleID != "no-self-approval" || d.Reason != ReasonRecordUnread {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if d := e.Evaluate(c, "approve_po", nil); d.Effect != EffectDeny || d.Reason != ReasonRecordUnread {
		t.Fatalf("Evaluate has no record: %+v", d)
	}
	if d := e.Evaluate(c, "create_po", nil); d.Effect != EffectAllow {
		t.Fatalf("Evaluate of a call no rule asks the record about: %+v", d)
	}
	// A listing: a rule that reads the record is not decisive, so the tool
	// it may refuse is still listed.
	if !e.MayEverAllow(c, "approve_po") || !e.MayEverAllow(c, "pay_po") {
		t.Fatal("a tool behind an `after` rule is hidden from the listing")
	}
}

// TestMonitorRules: a monitor rule that matches is reported and decides
// nothing: the verdict is the one the rules after it give, and it carries the
// matches on every path out.
func TestMonitorRules(t *testing.T) {
	e, err := Load(strings.NewReader(acrossPolicy))
	if err != nil {
		t.Fatal(err)
	}
	restart := map[string]any{"command": "systemctl restart nginx"}
	d := e.Evaluate(Caller{Agent: "bot"}, "ssh_exec", restart)
	if d.Effect != EffectAllow || d.RuleID != "restarts" {
		t.Fatalf("the verdict under a monitor rule: %+v", d)
	}
	if len(d.Monitored) != 1 || d.Monitored[0] != (Monitored{RuleID: "would-freeze", Effect: EffectDeny, Reason: "a freeze we are thinking of"}) {
		t.Fatalf("the match: %+v", d.Monitored)
	}
	if d := e.Evaluate(Caller{Agent: "bot"}, "ssh_exec", map[string]any{"command": "uptime"}); d.RuleID != "shell" || len(d.Monitored) != 0 {
		t.Fatalf("a call the monitor rule does not match: %+v", d)
	}
	// A monitor rule that would deny hides nothing from a listing.
	only, err := Load(strings.NewReader("rules:\n  - id: m\n    tool: ssh_exec\n    monitor: true\n    effect: deny\n  - id: a\n    tool: ssh_exec\n    effect: allow\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !only.MayEverAllow(Caller{Agent: "bot"}, "ssh_exec") {
		t.Fatal("a monitor deny hid the tool")
	}
	// A monitor rule that would allow allows nothing: with no rule after it,
	// the call is denied, and the match is still reported.
	alone, err := Load(strings.NewReader("rules:\n  - id: m\n    tool: ssh_exec\n    monitor: true\n    effect: allow\n"))
	if err != nil {
		t.Fatal(err)
	}
	if d := alone.Evaluate(Caller{Agent: "bot"}, "ssh_exec", nil); d.Effect != EffectDeny || d.RuleID != "" || len(d.Monitored) != 1 {
		t.Fatalf("a monitor allow alone: %+v", d)
	}
	if alone.MayEverAllow(Caller{Agent: "bot"}, "ssh_exec") {
		t.Fatal("a monitor allow listed the tool")
	}
}

// TestBudgetAndTaintOnTheDecision: an allow carries its rule's budget for the
// caller to spend; a tainted run's privileged call is parked for the taint
// section's approvers whatever allowed it, and `delegate` always is
// privileged; a rule can read the taint; nothing changes without a section.
func TestBudgetAndTaintOnTheDecision(t *testing.T) {
	e, err := Load(strings.NewReader(acrossPolicy))
	if err != nil {
		t.Fatal(err)
	}
	clean, tainted := Caller{Agent: "bot"}, Caller{Agent: "bot", RunTainted: true}
	restart := map[string]any{"command": "systemctl restart nginx"}
	d := e.Evaluate(clean, "ssh_exec", restart)
	if d.Budget == nil || *d.Budget != (Budget{Calls: 2, PerMinutes: 60}) || d.BudgetTool != "" || d.Budget.Window() != time.Hour {
		t.Fatalf("a rule's budget: %+v", d)
	}
	if d := e.Evaluate(clean, "db_query", nil); d.Budget == nil || d.Budget.Of != OfTool || d.BudgetTool != "db_query" {
		t.Fatalf("a tool's budget: %+v", d)
	}
	if d := e.Evaluate(clean, "ssh_exec", map[string]any{"command": "uptime"}); d.Budget != nil {
		t.Fatalf("a rule with no budget: %+v", d)
	}

	for tool, privileged := range map[string]bool{"ssh_exec": true, "db_query": true, "delegate": true, "http_call": false, "create_po": false} {
		if e.Privileged(tool) != privileged {
			t.Errorf("Privileged(%s) = %v", tool, !privileged)
		}
	}
	for tool, untrusted := range map[string]bool{"http_call": true, "notes__query": true, "wiki__search": false, "ssh_exec": false, "delegate": false} {
		if e.UntrustedOutput(tool) != untrusted {
			t.Errorf("UntrustedOutput(%s) = %v", tool, !untrusted)
		}
	}
	d = e.Evaluate(tainted, "ssh_exec", map[string]any{"command": "uptime"})
	if d.Effect != EffectRequireApproval || !d.Tainted || d.RuleID != "shell" || d.Reason != ReasonTainted || strings.Join(d.Approvers, ",") != "sre-oncall" {
		t.Fatalf("a privileged call of a tainted run: %+v", d)
	}
	if d := e.Evaluate(tainted, "delegate", nil); d.Effect != EffectRequireApproval || !d.Tainted {
		t.Fatalf("a tainted run handing its authority on: %+v", d)
	}
	if d := e.Evaluate(tainted, "http_call", nil); d.Effect != EffectAllow || d.Tainted {
		t.Fatalf("a call that is not privileged, tainted run: %+v", d)
	}
	if d := e.Evaluate(clean, "ssh_exec", map[string]any{"command": "uptime"}); d.Effect != EffectAllow || d.Tainted {
		t.Fatalf("a privileged call of a clean run: %+v", d)
	}
	// A rule reads the taint: the tainted run matches no db_query rule.
	if d := e.Evaluate(tainted, "db_query", nil); d.Effect != EffectDeny || d.RuleID != "" {
		t.Fatalf("db_query in a tainted run: %+v", d)
	}
	// A deny stays a deny, and an approval keeps its own approvers.
	strict, err := Load(strings.NewReader("taint:\n  approvers: [sre]\n  privileged: [ssh_exec, db_query]\nrules:\n  - id: no\n    tool: ssh_exec\n    effect: deny\n  - id: dba\n    tool: db_query\n    effect: require_approval\n    approvers: [dba]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if d := strict.Evaluate(tainted, "ssh_exec", nil); d.Effect != EffectDeny || d.Tainted {
		t.Fatalf("a denied privileged call: %+v", d)
	}
	if d := strict.Evaluate(tainted, "db_query", nil); d.Effect != EffectRequireApproval || d.Tainted || strings.Join(d.Approvers, ",") != "dba" {
		t.Fatalf("a call a rule already parks: %+v", d)
	}
	// Without a taint section nothing is privileged and nothing taints.
	plain, err := Load(strings.NewReader("rules:\n  - id: a\n    effect: allow\n"))
	if err != nil {
		t.Fatal(err)
	}
	if plain.Privileged("delegate") || plain.UntrustedOutput("notes__query") || plain.Taint() != nil {
		t.Fatal("a policy with no taint section taints or privileges")
	}
	if d := plain.Evaluate(tainted, "delegate", nil); d.Effect != EffectAllow || d.Tainted {
		t.Fatalf("no taint section: %+v", d)
	}
	if got := e.Taint(); got == nil || len(got.Privileged) != 2 {
		t.Fatalf("Taint(): %+v", got)
	}
}

// TestAcrossCallsRefusedAtLoad: every shape that would load as something
// other than what the operator wrote.
func TestAcrossCallsRefusedAtLoad(t *testing.T) {
	rule := func(body string) string { return "rules:\n  - id: r\n    tool: ssh_exec\n" + body }
	for name, c := range map[string]struct{ doc, why string }{
		"after on an allow":            {rule("    effect: allow\n    after: { tool: create_po, same: run, within_minutes: 5 }\n"), "never allow one"},
		"after with no tool":           {rule("    effect: deny\n    after: { same: run, within_minutes: 5 }\n"), "after.tool"},
		"after on a reserved tool":     {rule("    effect: deny\n    after: { tool: collect_result, same: run, within_minutes: 5 }\n"), "after.tool"},
		"after with no scope":          {rule("    effect: deny\n    after: { tool: create_po, within_minutes: 5 }\n"), "after.same"},
		"after in an unknown scope":    {rule("    effect: deny\n    after: { tool: create_po, same: agent, within_minutes: 5 }\n"), "after.same"},
		"after with no window":         {rule("    effect: deny\n    after: { tool: create_po, same: run }\n"), "within_minutes"},
		"after with a window too long": {rule("    effect: deny\n    after: { tool: create_po, same: run, within_minutes: 43201 }\n"), "within_minutes"},
		"after with an unknown key":    {rule("    effect: deny\n    after: { tool: create_po, same: run, within_minutes: 5, status: executed }\n"), "not found"},
		"a budget on a deny":           {rule("    effect: deny\n    budget: { calls: 1, per_minutes: 1 }\n"), "allow rule"},
		"a budget on an approval":      {rule("    effect: require_approval\n    approvers: [sre]\n    budget: { calls: 1, per_minutes: 1 }\n"), "allow rule"},
		"a budget on a monitor rule":   {rule("    effect: allow\n    monitor: true\n    budget: { calls: 1, per_minutes: 1 }\n"), "monitor rule"},
		"a budget of no calls":         {rule("    effect: allow\n    budget: { calls: 0, per_minutes: 1 }\n"), "budget.calls"},
		"a budget with no window":      {rule("    effect: allow\n    budget: { calls: 1 }\n"), "budget.per_minutes"},
		"a budget of an unknown kind":  {rule("    effect: allow\n    budget: { calls: 1, per_minutes: 1, of: agent }\n"), "budget.of"},
		"a tool budget on any tool":    {"rules:\n  - id: r\n    effect: allow\n    budget: { calls: 1, per_minutes: 1, of: tool }\n", "name its tool"},
		"monitor that is not a bool":   {rule("    effect: deny\n    monitor: sometimes\n"), "parse"},
		"taint with no approvers":      {"taint:\n  privileged: [ssh_exec]\n" + rule("    effect: allow\n"), "no approvers"},
		"taint naming no tool":         {"taint:\n  approvers: [sre]\n  privileged: [\"ssh exec\"]\n" + rule("    effect: allow\n"), "taint.privileged"},
		"taint naming a reserved one":  {"taint:\n  approvers: [sre]\n  untrusted: [collect_result]\n" + rule("    effect: allow\n"), "taint.untrusted"},
		"trusted and untrusted":        {"taint:\n  approvers: [sre]\n  untrusted: [notes__query]\n  trusted: [notes__query]\n" + rule("    effect: allow\n"), "both trusted and untrusted"},
		"a native tool as trusted":     {"taint:\n  approvers: [sre]\n  trusted: [ssh_exec]\n" + rule("    effect: allow\n"), "not an upstream tool"},
		"taint with an unknown key":    {"taint:\n  approvers: [sre]\n  default: untrusted\n" + rule("    effect: allow\n"), "not found"},
		"a rule on caller.tainted":     {rule("    effect: allow\n    when: { caller.tainted: \"true\" }\n"), "unknown caller attribute"},
	} {
		if _, err := Load(strings.NewReader(c.doc)); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want a refusal saying %q", name, err, c.why)
		}
	}
	// And the shapes that load.
	for name, doc := range map[string]string{
		"a monitor allow":           rule("    effect: allow\n    monitor: true\n"),
		"a monitor with after":      rule("    effect: deny\n    monitor: true\n    after: { tool: create_po, same: user, within_minutes: 43200 }\n"),
		"taint with only approvers": "taint:\n  approvers: [sre]\n" + rule("    effect: allow\n"),
		"a rule on the taint":       rule("    effect: deny\n    when: { caller.run_tainted: \"true\" }\n"),
	} {
		if _, err := Load(strings.NewReader(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestExamplePolicyLoads: the file shipped under deploy/ is what an operator
// starts from. It loads as it is, and so do the examples of policy across
// calls it carries commented out, once the comment marks are taken off.
func TestExamplePolicyLoads(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "agent-broker", "policy.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(strings.NewReader(string(raw))); err != nil {
		t.Fatalf("the example policy: %v", err)
	}
	// From the heading of the Phase 64 examples to the end of the file, every
	// commented YAML line is uncommented; prose comments end in a period, a
	// colon followed by nothing, or hold no key, and are dropped.
	_, tail, ok := strings.Cut(string(raw), "  # Policy across calls (Phase 64).")
	if !ok {
		t.Fatal("the example policy carries no examples of policy across calls")
	}
	yamlLine := regexp.MustCompile(`^\s*#(\s+(- )?[a-z_.]+:( .*)?)$`)
	var rules, taint []string
	inTaint := false
	for _, line := range strings.Split(tail, "\n") {
		m := yamlLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		body := strings.TrimPrefix(m[1], " ")
		if strings.HasPrefix(body, "taint:") {
			inTaint = true
		}
		if inTaint {
			taint = append(taint, body)
		} else {
			rules = append(rules, body)
		}
	}
	doc := strings.Join(taint, "\n") + "\nrules:\n" + strings.Join(rules, "\n") + "\n"
	e, err := Load(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("the commented examples, uncommented, do not load: %v\n%s", err, doc)
	}
	var after, monitor, budget int
	for _, r := range e.Rules() {
		if r.After != nil {
			after++
		}
		if r.Monitor {
			monitor++
		}
		if r.Budget != nil {
			budget++
		}
	}
	if after != 2 || monitor != 1 || budget != 1 || e.Taint() == nil || !e.Privileged("ssh_exec") || e.UntrustedOutput("wiki__search") {
		t.Fatalf("the examples: %d after, %d monitor, %d budget, taint %+v\n%s", after, monitor, budget, e.Taint(), doc)
	}
}
