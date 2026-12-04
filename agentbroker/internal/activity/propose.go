package activity

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
)

// Least privilege, proposed (Phase 59). Propose writes the narrowest policy
// that would have allowed what the period recorded, and never anything the
// policy in force would not: it is the live policy, in its order, with
//   - each deny rule kept as it is (a deny never widens);
//   - each rule that let calls run narrowed, tool by tool, to the agents that
//     ran them and, for a tool that takes a target, to those targets, keeping
//     its own conditions, decision and approvers;
//   - what that rule matched beyond the record refused right after it, so no
//     call can fall from it to a later, wider rule;
//   - a rule that let nothing run in the period refused outright.
//
// What the policy in force says across calls (Phase 64) is carried as it is,
// since leaving any of it out would widen: a rule's `after` stays on the rule
// and on the refusals written from it; a monitor rule, which decides nothing,
// is kept untouched; a budget stays on the one rule a budgeted rule narrows
// to, and a budgeted rule that names no tool is kept whole, because splitting
// it by tool would give each part the whole budget; the taint section is
// copied.
//
// Every call is then decided by the proposal exactly as the policy in force
// decided it, or refused: a recorded call keeps its decision, and nothing
// else is allowed that was not. PAMvMCP never applies it: it is handed to
// the rehearsal, and adopted only by a human editing the policy file.

// ProposedRule is one rule of a proposal, in the policy file's own shape.
type ProposedRule struct {
	ID         string         `yaml:"id"`
	Tool       string         `yaml:"tool,omitempty"`
	Agents     []string       `yaml:"agents,omitempty"`
	NotAgents  []string       `yaml:"not_agents,omitempty"`
	When       map[string]any `yaml:"when,omitempty"`
	Effect     string         `yaml:"effect"`
	Approvers  []string       `yaml:"approvers,omitempty"`
	Scope      string         `yaml:"scope,omitempty"`
	TTLSeconds int            `yaml:"ttl_seconds,omitempty"`
	Reason     string         `yaml:"reason,omitempty"`
	After      *policy.After  `yaml:"after,omitempty"`
	Monitor    bool           `yaml:"monitor,omitempty"`
	Budget     *policy.Budget `yaml:"budget,omitempty"`
}

// Proposal is the proposed policy and what it rests on.
type Proposal struct {
	Rules []ProposedRule
	// Taint is the taint section of the policy in force, copied (Phase 64);
	// the caller sets it.
	Taint *policy.Taint
	// Calls counts the executed calls it was written from; Narrowed the
	// rules that let them run, Refused the rules that let nothing run.
	Calls, Narrowed, Refused int
}

// usage is what one rule let one tool do in the period.
type usage struct {
	agents, targets []string
	untargeted      bool
	calls           int
}

// Propose writes the proposal for a map, given the rules in force.
func Propose(m *Map, live []policy.Rule) Proposal {
	used := map[string]map[string]*usage{} // rule -> tool -> usage
	p := Proposal{}
	for _, a := range m.Agents {
		for _, u := range a.Uses {
			if u.Outcome != Executed || u.Rule == "" || u.Tool == "" {
				continue
			}
			p.Calls += u.Calls
			if used[u.Rule] == nil {
				used[u.Rule] = map[string]*usage{}
			}
			us := used[u.Rule][u.Tool]
			if us == nil {
				us = &usage{}
				used[u.Rule][u.Tool] = us
			}
			us.calls += u.Calls
			if !slices.Contains(us.agents, a.Agent) {
				us.agents = append(us.agents, a.Agent)
			}
			if u.Target == "" {
				us.untargeted = true
			} else if !slices.Contains(us.targets, u.Target) {
				us.targets = append(us.targets, u.Target)
			}
		}
	}
	ids := map[string]bool{}
	for _, r := range live {
		ids[r.ID] = true
	}
	unique := func(id string) string {
		out := id
		for n := 2; ids[out]; n++ {
			out = fmt.Sprintf("%s-%d", id, n)
		}
		ids[out] = true
		return out
	}
	type emitted struct {
		rule ProposedRule
		// guard marks the refusal written after a narrowed rule: needed only
		// while a later rule could match what it refuses.
		guard bool
	}
	var out []emitted
	for _, r := range live {
		// A deny never widens. A monitor rule decides nothing, so it let
		// nothing run and is not "unused": it stays as it is. And a budget
		// over every tool cannot be split by tool without multiplying it.
		if r.Effect == policy.EffectDeny || r.Monitor || (r.Budget != nil && r.Tool == "") {
			out = append(out, emitted{rule: asProposed(r)})
			continue
		}
		tools := used[r.ID]
		if len(tools) == 0 {
			p.Refused++
			d := asProposed(r)
			d.ID, d.Effect, d.Approvers, d.TTLSeconds, d.Budget = unique(r.ID+"-unused"), string(policy.EffectDeny), nil, 0, nil
			d.Reason = "refused: " + r.ID + " let nothing run in the period"
			out = append(out, emitted{rule: d})
			continue
		}
		p.Narrowed++
		names := make([]string, 0, len(tools))
		for t := range tools {
			names = append(names, t)
		}
		sort.Strings(names)
		for _, tool := range names {
			us := tools[tool]
			n := asProposed(r)
			n.ID = unique(r.ID + "-least-" + strings.ReplaceAll(tool, "_", "-"))
			n.Tool = tool
			sort.Strings(us.agents)
			n.Agents = us.agents
			if !us.untargeted {
				sort.Strings(us.targets)
				if n.When == nil {
					n.When = map[string]any{}
				}
				n.When["args.target"] = map[string]any{"in": us.targets}
			}
			n.Reason = fmt.Sprintf("%s, narrowed to what it let run: %d call(s) by %s", r.ID, us.calls, strings.Join(us.agents, ", "))
			out = append(out, emitted{rule: n})
		}
		d := asProposed(r)
		d.ID, d.Effect, d.Approvers, d.TTLSeconds, d.Budget = unique(r.ID+"-else"), string(policy.EffectDeny), nil, 0, nil
		d.Reason = "refused: what " + r.ID + " matched beyond the record"
		out = append(out, emitted{rule: d, guard: true})
	}
	// A guard is kept only while a later rule that lets a call through could
	// match what it refuses: the same tool, or a rule naming none.
	for i, e := range out {
		if !e.guard {
			p.Rules = append(p.Rules, e.rule)
			continue
		}
		for _, later := range out[i+1:] {
			if later.rule.Effect != string(policy.EffectDeny) && (e.rule.Tool == "" || later.rule.Tool == "" || later.rule.Tool == e.rule.Tool) {
				p.Rules = append(p.Rules, e.rule)
				break
			}
		}
	}
	return p
}

// asProposed is a rule in force as the proposal writes it.
func asProposed(r policy.Rule) ProposedRule {
	pr := ProposedRule{ID: r.ID, Tool: r.Tool, Agents: slices.Clone(r.Agents), NotAgents: slices.Clone(r.NotAgents), Effect: string(r.Effect),
		Approvers: slices.Clone(r.Approvers), Scope: r.Scope, TTLSeconds: r.TTLSeconds, Reason: r.Reason, Monitor: r.Monitor}
	if r.After != nil {
		a := *r.After
		pr.After = &a
	}
	if r.Budget != nil {
		b := *r.Budget
		pr.Budget = &b
	}
	if len(r.When) > 0 {
		pr.When = make(map[string]any, len(r.When))
		for attr, c := range r.When {
			pr.When[attr] = conditionYAML(c)
		}
	}
	return pr
}

// conditionYAML writes a condition back as the policy file states one: a
// scalar for equality, else a one-key mapping.
func conditionYAML(c policy.Condition) any {
	switch {
	case c.Eq != nil:
		return *c.Eq
	case c.Not != nil:
		return map[string]any{"not": *c.Not}
	case c.In != nil:
		return map[string]any{"in": c.In}
	case c.NotIn != nil:
		return map[string]any{"not_in": c.NotIn}
	case c.Present != nil:
		return map[string]any{"present": *c.Present}
	case c.Gte != nil:
		return map[string]any{"gte": *c.Gte}
	case c.Gt != nil:
		return map[string]any{"gt": *c.Gt}
	case c.Lte != nil:
		return map[string]any{"lte": *c.Lte}
	case c.Lt != nil:
		return map[string]any{"lt": *c.Lt}
	}
	return nil
}

// YAML renders the proposal as a policy file, under a header of comments.
func (p Proposal) YAML(header string) (string, error) {
	body := struct {
		Taint *policy.Taint  `yaml:"taint,omitempty"`
		Rules []ProposedRule `yaml:"rules"`
	}{Taint: p.Taint, Rules: p.Rules}
	if body.Rules == nil {
		body.Rules = []ProposedRule{}
	}
	raw, err := yaml.Marshal(body)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, line := range strings.Split(strings.TrimRight(header, "\n"), "\n") {
		b.WriteString("# " + line + "\n")
	}
	b.Write(raw)
	return b.String(), nil
}
