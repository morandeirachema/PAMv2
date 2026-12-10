package policy

import (
	"strings"
	"testing"
)

// A person has one spelling (PAMv2's Phase 9), and every owner was renamed to
// it: a rule that names a person in the capitals it was written with reads
// them as that person still. Found by the audit of 2026-12-10, where an
// exclusion written "Alice" stopped excluding alice.
func TestARuleNamesAPersonInAnySpelling(t *testing.T) {
	e, err := Load(strings.NewReader(`
rules:
  - id: not-hers
    tool: ssh_exec
    not_agents: [Alice]
    effect: allow
  - id: hers-db
    tool: db_query
    when:
      caller.on_behalf_of: Alice
    effect: allow
  - id: others-http
    tool: http_call
    when:
      caller.on_behalf_of: {not_in: [Alice, Bob]}
    effect: allow
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"alice", "Alice", " ALICE "} {
		c := Caller{Agent: "bot", OnBehalfOf: owner}
		if d := e.Decide(c, "ssh_exec", nil, Facts{}); d.Effect != EffectDeny {
			t.Fatalf("owner %q: the exclusion did not hold: %+v", owner, d)
		}
		if d := e.Decide(c, "db_query", nil, Facts{}); d.Effect != EffectAllow {
			t.Fatalf("owner %q: the rule naming her did not match: %+v", owner, d)
		}
		if d := e.Decide(c, "http_call", nil, Facts{}); d.Effect != EffectDeny {
			t.Fatalf("owner %q: not_in did not exclude her: %+v", owner, d)
		}
	}
	other := Caller{Agent: "bot", OnBehalfOf: "carol"}
	if d := e.Decide(other, "ssh_exec", nil, Facts{}); d.Effect != EffectAllow {
		t.Fatalf("another owner: %+v", d)
	}
	if d := e.Decide(other, "db_query", nil, Facts{}); d.Effect != EffectDeny {
		t.Fatalf("another owner matched the rule naming alice: %+v", d)
	}
}
