package policy

import (
	"strings"
	"testing"
)

func load(t *testing.T, y string) *Engine {
	t.Helper()
	e, err := Load(strings.NewReader(y))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestFirstMatchAndImplicitDeny(t *testing.T) {
	e := load(t, `
rules:
  - id: deny-rm
    tool: ssh_exec
    when: { args.command: { in: ["rm -rf /"] } }
    effect: deny
  - id: allow-uptime
    tool: ssh_exec
    agents: [bot]
    when: { args.command: uptime }
    effect: allow
    scope: "ssh:{target}"
`)
	bot := Caller{Agent: "bot", OnBehalfOf: "alice"}
	d := e.Evaluate(bot, "ssh_exec", map[string]any{"command": "uptime", "target": "web"})
	if d.Effect != EffectAllow || d.RuleID != "allow-uptime" || d.Scope != "ssh:web" {
		t.Fatalf("%+v", d)
	}
	d = e.Evaluate(bot, "ssh_exec", map[string]any{"command": "rm -rf /"})
	if d.Effect != EffectDeny || d.RuleID != "deny-rm" {
		t.Fatalf("%+v", d)
	}
	// Another agent: no allow rule matches → implicit deny.
	if d := e.Evaluate(Caller{Agent: "other"}, "ssh_exec", map[string]any{"command": "uptime"}); d.Effect != EffectDeny || d.RuleID != "" {
		t.Fatalf("%+v", d)
	}
	// Unknown tool → implicit deny.
	if d := e.Evaluate(bot, "nope", nil); d.Effect != EffectDeny {
		t.Fatalf("%+v", d)
	}
	// Scope values are sanitised: no control characters, bounded length.
	if d := e.Evaluate(bot, "ssh_exec", map[string]any{"command": "uptime", "target": "a\nb\x01" + strings.Repeat("x", 200)}); strings.ContainsAny(d.Scope, "\n\x01") || len([]rune(d.Scope)) > 130 {
		t.Fatalf("scope not sanitised: %q", d.Scope)
	}
	// Scope template naming an absent argument denies.
	if d := e.Evaluate(bot, "ssh_exec", map[string]any{"command": "uptime"}); d.Effect != EffectDeny || !strings.Contains(d.Reason, "target") {
		t.Fatalf("scope presence: %+v", d)
	}
}

func TestOmissionCannotSatisfyNegatives(t *testing.T) {
	e := load(t, `
rules:
  - id: not-the-vault
    tool: list_credentials
    effect: allow
    when: { args.target: { not_in: [vault-prod] } }
  - id: unscoped-form
    tool: list_credentials
    effect: allow
    when: { args.target: { present: false } }
`)
	c := Caller{Agent: "bot"}
	if d := e.Evaluate(c, "list_credentials", map[string]any{}); d.RuleID != "unscoped-form" {
		t.Fatalf("absent target must fall through not_in to the present:false rule, got %+v", d)
	}
	if d := e.Evaluate(c, "list_credentials", map[string]any{"target": "vault-prod"}); d.Effect != EffectDeny {
		t.Fatalf("block-listed value admitted: %+v", d)
	}
	if d := e.Evaluate(c, "list_credentials", map[string]any{"target": "web"}); d.RuleID != "not-the-vault" {
		t.Fatalf("%+v", d)
	}
	// Numeric operators need presence and a number.
	e2 := load(t, "rules:\n  - id: big\n    effect: require_approval\n    approvers: [cfo]\n    when: { args.amount: { gte: 5000 } }\n    ttl_seconds: 60\n")
	if d := e2.Evaluate(c, "pay", map[string]any{"amount": float64(6000)}); d.Effect != EffectRequireApproval || d.TTL.Seconds() != 60 || d.Approvers[0] != "cfo" {
		t.Fatalf("%+v", d)
	}
	if d := e2.Evaluate(c, "pay", map[string]any{"amount": "lots"}); d.Effect != EffectDeny {
		t.Fatalf("%+v", d)
	}
}

func TestCallerConditions(t *testing.T) {
	e := load(t, `
rules:
  - id: owner-gate
    effect: allow
    when: { caller.on_behalf_of: alice, caller.identity_kind: key }
    not_agents: [rogue]
`)
	if d := e.Evaluate(Caller{Agent: "bot", OnBehalfOf: "alice"}, "x", nil); d.Effect != EffectAllow {
		t.Fatalf("%+v", d)
	}
	if d := e.Evaluate(Caller{Agent: "bot", OnBehalfOf: "bob"}, "x", nil); d.Effect != EffectDeny {
		t.Fatalf("%+v", d)
	}
	if d := e.Evaluate(Caller{Agent: "rogue", OnBehalfOf: "alice"}, "x", nil); d.Effect != EffectDeny {
		t.Fatalf("not_agents ignored: %+v", d)
	}
}

func TestMayEverAllow(t *testing.T) {
	e := load(t, `
rules:
  - id: never
    tool: reveal
    effect: deny
  - id: maybe
    tool: ssh_exec
    agents: [bot]
    when: { args.target: stg }
    effect: allow
  - id: pending
    tool: pay
    effect: require_approval
    approvers: [cfo]
`)
	bot, other := Caller{Agent: "bot"}, Caller{Agent: "other"}
	for _, c := range []struct {
		c    Caller
		tool string
		want bool
	}{{bot, "reveal", false}, {bot, "ssh_exec", true}, {other, "ssh_exec", false}, {other, "pay", true}, {bot, "unknown", false}} {
		if got := e.MayEverAllow(c.c, c.tool); got != c.want {
			t.Errorf("MayEverAllow(%s, %s) = %v", c.c.Agent, c.tool, got)
		}
	}
}

func TestLoadRejects(t *testing.T) {
	bad := map[string]string{
		"no rules":           "rules: []\n",
		"no id":              "rules:\n  - effect: allow\n",
		"dup id":             "rules:\n  - id: a\n    effect: allow\n  - id: a\n    effect: deny\n",
		"bad effect":         "rules:\n  - id: a\n    effect: maybe\n",
		"approval no groups": "rules:\n  - id: a\n    effect: require_approval\n",
		"approvers on allow": "rules:\n  - id: a\n    effect: allow\n    approvers: [x]\n",
		"ttl on allow":       "rules:\n  - id: a\n    effect: allow\n    ttl_seconds: 5\n",
		"unknown key":        "rules:\n  - id: a\n    effect: allow\n    reggex: x\n",
		"unknown operator":   "rules:\n  - id: a\n    effect: allow\n    when: { args.x: { regex: a } }\n",
		"two operators":      "rules:\n  - id: a\n    effect: allow\n    when: { args.x: { in: [a], not: b } }\n",
		"bad condition key":  "rules:\n  - id: a\n    effect: allow\n    when: { target: x }\n",
		"bad caller attr":    "rules:\n  - id: a\n    effect: allow\n    when: { caller.model: x }\n",
		"bad tool name":      "rules:\n  - id: a\n    tool: 'a b'\n    effect: allow\n",
		"bad scope":          "rules:\n  - id: a\n    effect: allow\n    scope: 'x{'\n",
		"reserved collect":   "rules:\n  - id: a\n    tool: collect_result\n    effect: deny\n",
		"reserved withdraw":  "rules:\n  - id: a\n    tool: withdraw_call\n    effect: allow\n",
	}
	for name, y := range bad {
		if _, err := Load(strings.NewReader(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestReservedTools (Phase 45): the two tools over a parked call are the only
// reserved names, the refusal says why, a rule that names no tool still loads
// (it is never consulted for them), and a name an upstream tool is brokered
// under, `<target>__<tool>`, cannot be one of them.
func TestReservedTools(t *testing.T) {
	for _, name := range []string{ToolCollectResult, ToolWithdrawCall} {
		if !ReservedTool(name) || strings.Contains(name, "__") {
			t.Errorf("%s: reserved %v", name, ReservedTool(name))
		}
		_, err := Load(strings.NewReader("rules:\n  - id: r\n    tool: " + name + "\n    effect: allow\n"))
		if err == nil || !strings.Contains(err.Error(), `rule "r"`) || !strings.Contains(err.Error(), "is reserved") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"", "collect", "collect_results", "Collect_Result", "billing__collect_result", "ssh_exec"} {
		if ReservedTool(name) {
			t.Errorf("%q is reserved", name)
		}
	}
	if _, err := Load(strings.NewReader("rules:\n  - id: everything\n    effect: deny\n")); err != nil {
		t.Errorf("a rule that names no tool: %v", err)
	}
}

// TestCallerUserIssuer (gap G63): caller.user_issuer is the issuer that
// vouched for caller.user, so a rule can name one provider's 1001 and not
// another's. It is absent when there is no user, and when the issuer was not
// kept (a call parked before it was): no value operator matches either.
func TestCallerUserIssuer(t *testing.T) {
	e, err := Load(strings.NewReader(`
rules:
  - id: corp-1001
    tool: t
    when:
      caller.user: "1001"
      caller.user_issuer: https://corp.example
    effect: allow
  - id: issuer-unknown
    tool: t
    when: { caller.user: { present: true }, caller.user_issuer: { present: false } }
    effect: require_approval
    approvers: [sre]
  - id: not-corp
    tool: u
    when: { caller.user_issuer: { not: https://corp.example } }
    effect: allow
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		user, issuer, tool, want string
	}{
		{"1001", "https://corp.example", "t", "corp-1001"},
		{"1001", "https://partner.example", "t", ""},
		{"1001", "", "t", "issuer-unknown"},
		{"", "https://corp.example", "t", ""},
		{"1001", "https://partner.example", "u", "not-corp"},
		{"1001", "https://corp.example", "u", ""},
		{"", "", "u", ""},
		{"", "https://partner.example", "u", ""},
	} {
		d := e.Evaluate(Caller{Agent: "copilot", User: c.user, UserIssuer: c.issuer}, c.tool, nil)
		if d.RuleID != c.want || (c.want == "" && d.Effect != EffectDeny) {
			t.Errorf("user %q of %q on %s matched %q (%s), want %q", c.user, c.issuer, c.tool, d.RuleID, d.Effect, c.want)
		}
	}
}

// TestCallerPurpose (Phase 58): caller.purpose is the purpose an
// administrator registered for the agent, never what the agent declares. It
// is absent for an agent registered without one, so no value operator
// matches that agent: only `present: false` does.
func TestCallerPurpose(t *testing.T) {
	e, err := Load(strings.NewReader(`
rules:
  - id: patching
    tool: t
    when: { caller.purpose: "keeps the web tier patched" }
    effect: allow
  - id: not-patching
    tool: u
    when: { caller.purpose: { not: "keeps the web tier patched" } }
    effect: allow
  - id: unregistered
    tool: v
    when: { caller.purpose: { present: false } }
    effect: require_approval
    approvers: [sre]
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ purpose, tool, want string }{
		{"keeps the web tier patched", "t", "patching"},
		{"reads dashboards", "t", ""},
		{"", "t", ""},
		{"reads dashboards", "u", "not-patching"},
		{"", "u", ""},
		{"", "v", "unregistered"},
		{"reads dashboards", "v", ""},
	} {
		d := e.Evaluate(Caller{Agent: "bot", Purpose: c.purpose}, c.tool, nil)
		if d.RuleID != c.want || (c.want == "" && d.Effect != EffectDeny) {
			t.Errorf("purpose %q on %s matched %q (%s), want %q", c.purpose, c.tool, d.RuleID, d.Effect, c.want)
		}
	}
	if _, err := Load(strings.NewReader("rules:\n  - id: x\n    tool: t\n    when: { caller.purposes: x }\n    effect: allow\n")); err == nil {
		t.Fatal("a rule on caller.purposes, which does not exist, loaded")
	}
}

// TestCallerUser (Phase 47): caller.user is the human behind the session. It
// is absent for an agent acting on its own, so no value operator matches one
// (a list of users, an exclusion, an equality): only `present: false` does.
func TestCallerUser(t *testing.T) {
	e, err := Load(strings.NewReader(`
rules:
  - id: named
    tool: t
    when: { caller.user: { in: [alice, dana] } }
    effect: allow
  - id: not-mallory
    tool: t
    when: { caller.user: { not: mallory } }
    effect: require_approval
    approvers: [sre]
  - id: nobody-behind-it
    tool: t
    when: { caller.user: { present: false } }
    effect: deny
    reason: "an agent on its own"
  - id: exactly
    tool: u
    when: { caller.user: alice }
    effect: allow
`))
	if err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]string{"alice": "named", "dana": "named", "erin": "not-mallory", "Alice": "not-mallory", "": "nobody-behind-it"} {
		if d := e.Evaluate(Caller{Agent: "copilot", User: user}, "t", nil); d.RuleID != want {
			t.Errorf("user %q matched %q, want %q", user, d.RuleID, want)
		}
	}
	if d := e.Evaluate(Caller{Agent: "copilot", User: "mallory"}, "t", nil); d.Effect != EffectDeny || d.RuleID != "" {
		t.Errorf("mallory: %+v", d)
	}
	if d := e.Evaluate(Caller{Agent: "copilot"}, "u", nil); d.Effect != EffectDeny || d.RuleID != "" {
		t.Errorf("an agent on its own matched an equality on the user: %+v", d)
	}
	// The listing is not narrowed by it, as by no other condition: a rule that
	// could admit some caller keeps the tool listed, and the call is judged.
	if !e.MayEverAllow(Caller{Agent: "copilot", User: "alice"}, "u") || !e.MayEverAllow(Caller{Agent: "copilot"}, "u") {
		t.Error("MayEverAllow narrowed a listing by a condition")
	}
	if _, err := Load(strings.NewReader("rules:\n  - id: a\n    effect: allow\n    when: { caller.users: x }\n")); err == nil || !strings.Contains(err.Error(), "caller.user") {
		t.Errorf("a misspelt attribute: %v", err)
	}
}

// TestApproversInOneSpelling is PAMv2's Phase 16: a rule's approvers, and a
// taint section's, are read in the one spelling a person's groups are (lower
// case, no surrounding spaces), so a group written "DBAs" in the policy admits
// the "dbas" a directory asserts, as a grant to it does.
func TestApproversInOneSpelling(t *testing.T) {
	e := load(t, "rules:\n  - id: big\n    tool: ssh_exec\n    effect: require_approval\n    approvers: [' DBAs ', admin, dbas]\n")
	d := e.Decide(Caller{Agent: "bot"}, "ssh_exec", map[string]any{}, Facts{})
	if strings.Join(d.Approvers, ",") != "dbas,admin" {
		t.Fatalf("approvers: %v", d.Approvers)
	}
}
