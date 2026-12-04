// Package activity builds the activity map (Phase 59): from the chain, what
// each agent did in a period, per person behind its sessions, target, tool,
// rule and outcome, with counts and the last use. It is computed from the
// record on every read, so it can never disagree with it.
//
// Each call is counted once. Its rows (parked, decided, requested, executed,
// withdrawn…) are grouped by their `call:`; the call's outcome is the last one
// the period's rows give it, and its user, tool, target and rule are the first
// its rows name. A call whose rows start before the period is described by the
// rows inside it.
package activity

import (
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Outcomes, as the map names them.
const (
	Executed  = "executed"
	Denied    = "denied"
	Failed    = "failed"
	Stopped   = "stopped"
	Withdrawn = "withdrawn"
	Expired   = "expired"
	Pending   = "pending"
	// Requested is a call whose only rows in the period say it was asked
	// for: it was running when the period ended.
	Requested = "requested"
)

// outcomeOf is the outcome a chain row settles its call with; "" for a row
// that settles nothing (a human refused at the gate, a result collected).
func outcomeOf(action string) string {
	switch action {
	case store.ActionToolCallExecuted:
		return Executed
	case store.ActionToolCallDenied, store.ActionApprovalDenied:
		return Denied
	case store.ActionToolCallFailed:
		return Failed
	case store.ActionToolCallStopped:
		return Stopped
	case store.ActionToolCallWithdrawn:
		return Withdrawn
	case store.ActionApprovalExpired:
		return Expired
	case store.ActionToolCallPending:
		return Pending
	case store.ActionToolCallRequested:
		return Requested
	}
	return ""
}

// callActions are the rows that belong to a call.
var callActions = map[string]bool{
	store.ActionToolCallRequested: true, store.ActionToolCallExecuted: true, store.ActionToolCallDenied: true,
	store.ActionToolCallFailed: true, store.ActionToolCallStopped: true, store.ActionToolCallWithdrawn: true,
	store.ActionToolCallPending: true, store.ActionToolCallResumed: true,
	store.ActionApprovalGranted: true, store.ActionApprovalDenied: true, store.ActionApprovalRefused: true, store.ActionApprovalExpired: true,
}

// Use is one line of an agent's activity: what it did, for whom, where, under
// which rule, with what outcome, how often and when last.
type Use struct {
	User    string `json:"user,omitempty"`
	Target  string `json:"target,omitempty"`
	Tool    string `json:"tool"`
	Rule    string `json:"rule,omitempty"`
	Outcome string `json:"outcome"`
	Calls   int    `json:"calls"`
	// PlanSteps counts the calls that ran as a step of an approved plan
	// (Phase 58); Approved those that ran under a human's approval, plan
	// steps included.
	PlanSteps int       `json:"plan_steps,omitempty"`
	Approved  int       `json:"approved,omitempty"`
	Last      time.Time `json:"last"`
}

// Agent is one agent's activity in the period.
type Agent struct {
	Agent string    `json:"agent"`
	Users []string  `json:"users"`
	Calls int       `json:"calls"`
	Last  time.Time `json:"last"`
	Uses  []Use     `json:"uses"`
}

// Map is the period's activity, agent by agent.
type Map struct {
	Since  time.Time `json:"since"`
	Until  time.Time `json:"until"`
	Calls  int       `json:"calls"`
	Agents []Agent   `json:"agents"`
}

// call is one call as its rows describe it.
type call struct {
	agent, user, target, tool, rule, outcome string
	plan, approved                           bool
	last                                     time.Time
}

// Build makes the map of the rows in [since, until), given oldest first.
func Build(evs []store.ChainEvent, since, until time.Time) *Map {
	calls := map[string]*call{}
	var order []string
	for _, ev := range evs {
		if !callActions[ev.Action] || ev.TS.Before(since) || !ev.TS.Before(until) {
			continue
		}
		f := broker.ParseFields(ev.Detail)
		id := f["call"]
		if id == "" {
			continue
		}
		c, ok := calls[id]
		if !ok {
			c = &call{agent: ev.Actor}
			calls[id] = c
			order = append(order, id)
		}
		// Only a row that settles the call dates its use: a human's decision
		// or a collection of the result is not a use of the target.
		if o := outcomeOf(ev.Action); o != "" {
			c.outcome = o
			if ev.TS.After(c.last) {
				c.last = ev.TS
			}
		}
		first := func(dst *string, v string) {
			if *dst == "" {
				*dst = v
			}
		}
		first(&c.user, f["user"])
		first(&c.tool, f["tool"])
		first(&c.rule, f["rule"])
		if args, ok := f["args"]; ok {
			first(&c.target, broker.SummaryArgs(args)["target"])
		}
		if f["plan"] != "" {
			c.plan = true
		}
		if f["approver"] != "" {
			c.approved = true
		}
	}

	type useKey struct{ agent, user, target, tool, rule, outcome string }
	uses := map[useKey]*Use{}
	agents := map[string]*Agent{}
	m := &Map{Since: since, Until: until, Agents: []Agent{}}
	for _, id := range order {
		c := calls[id]
		if c.outcome == "" {
			continue // only rows that settle nothing: a refusal at the gate, a collection
		}
		m.Calls++
		a, ok := agents[c.agent]
		if !ok {
			a = &Agent{Agent: c.agent, Users: []string{}, Uses: []Use{}}
			agents[c.agent] = a
		}
		a.Calls++
		if c.last.After(a.Last) {
			a.Last = c.last
		}
		if c.user != "" && !contains(a.Users, c.user) {
			a.Users = append(a.Users, c.user)
		}
		k := useKey{c.agent, c.user, c.target, c.tool, c.rule, c.outcome}
		u, ok := uses[k]
		if !ok {
			u = &Use{User: c.user, Target: c.target, Tool: c.tool, Rule: c.rule, Outcome: c.outcome}
			uses[k] = u
		}
		u.Calls++
		if c.plan {
			u.PlanSteps++
		}
		if c.approved {
			u.Approved++
		}
		if c.last.After(u.Last) {
			u.Last = c.last
		}
	}
	for k, u := range uses {
		agents[k.agent].Uses = append(agents[k.agent].Uses, *u)
	}
	for _, a := range agents {
		sort.Strings(a.Users)
		sort.Slice(a.Uses, func(i, j int) bool { return less(a.Uses[i], a.Uses[j]) })
		m.Agents = append(m.Agents, *a)
	}
	sort.Slice(m.Agents, func(i, j int) bool { return m.Agents[i].Agent < m.Agents[j].Agent })
	return m
}

func less(a, b Use) bool {
	for _, p := range [][2]string{{a.User, b.User}, {a.Target, b.Target}, {a.Tool, b.Tool}, {a.Rule, b.Rule}, {a.Outcome, b.Outcome}} {
		if p[0] != p[1] {
			return p[0] < p[1]
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
