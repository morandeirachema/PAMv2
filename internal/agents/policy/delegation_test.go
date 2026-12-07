package policy

import (
	"strings"
	"testing"
)

// Phase 31: a delegated caller carries its delegator and chain; both are
// absent for a caller with its own credential, and not_agents reaches every
// agent in the chain, so an excluded agent cannot act through a child.
func TestDelegatedCaller(t *testing.T) {
	e := load(t, `
rules:
  - id: only-what-orch-delegated
    tool: list_credentials
    when: { caller.delegator: orch, caller.identity_kind: delegated }
    effect: allow
  - id: chain-pinned
    tool: ssh_exec
    when: { caller.actor_chain: { in: ["orch>worker"] } }
    effect: allow
  - id: everyone-but-rogue
    tool: list_targets
    not_agents: [rogue]
    effect: allow
`)
	child := Caller{Agent: "worker", OnBehalfOf: "olivia", Kind: "delegated", Delegator: "orch", Chain: []string{"orch", "worker"}}
	own := Caller{Agent: "worker", OnBehalfOf: "wendy", Kind: "key"}
	if d := e.Evaluate(child, "list_credentials", nil); d.Effect != EffectAllow {
		t.Fatalf("delegated: %+v", d)
	}
	if d := e.Evaluate(own, "list_credentials", nil); d.Effect != EffectDeny {
		t.Fatalf("own key matched caller.delegator: %+v", d)
	}
	if d := e.Evaluate(child, "ssh_exec", nil); d.Effect != EffectAllow || d.RuleID != "chain-pinned" {
		t.Fatalf("actor_chain: %+v", d)
	}
	deeper := child
	deeper.Chain, deeper.Delegator, deeper.Agent = []string{"orch", "worker", "helper"}, "worker", "helper"
	if d := e.Evaluate(deeper, "ssh_exec", nil); d.Effect != EffectDeny {
		t.Fatalf("a longer chain matched a pinned one: %+v", d)
	}
	viaRogue := Caller{Agent: "worker", OnBehalfOf: "alice", Kind: "delegated", Delegator: "rogue", Chain: []string{"rogue", "worker"}}
	if d := e.Evaluate(viaRogue, "list_targets", nil); d.Effect != EffectDeny {
		t.Fatalf("not_agents escaped by delegating: %+v", d)
	}
	if d := e.Evaluate(child, "list_targets", nil); d.Effect != EffectAllow {
		t.Fatalf("%+v", d)
	}
	if _, err := Load(strings.NewReader("rules:\n  - id: x\n    effect: allow\n    when: { caller.delegate_of: orch }\n")); err == nil {
		t.Fatal("unknown caller attribute accepted")
	}
}
