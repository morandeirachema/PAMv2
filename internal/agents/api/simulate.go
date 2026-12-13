package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid"
	"github.com/morandeirachema/pamv2/internal/agents/policy"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// Phase 20 — policy simulation. A policy change is the one edit that silently
// re-decides every future call, so a human can rehearse it first: evaluate one
// would-be call under the live rules, or replay the recorded calls through a
// candidate file and read what would have decided differently. Nothing here
// runs a tool, writes a chain row, or counts against an agent's rate or budget.

// Simulation action names (primary trail, actor is the human).
const (
	ActionPolicyEvaluated = store.ActionPolicyEvaluated
	ActionPolicySimulated = store.ActionPolicySimulated
)

// verdictActions are the chain rows that carry one call's policy verdict with
// its full arguments: an allowed call's `requested` row (the one with no
// `approver:`, which is the agent's own request rather than the execution of
// an approved one), a `denied` row, and a `pending_approval` row.
var verdictActions = map[string]bool{
	broker.ActionToolCallRequested: true,
	broker.ActionToolCallDenied:    true,
	broker.ActionToolCallPending:   true,
}

const (
	simulateDefaultLimit = 1000
	simulateMaxLimit     = 10000
	simulateMaxChanges   = 500
	simulatePage         = 500
	// evaluateEffectRefused is the verdict for arguments the broker would refuse
	// before policy (schema or size): the call would record `failed`, never a
	// policy effect, and saying `deny` would misname the rule that stopped it.
	evaluateEffectRefused = "refused"
)

func (s *Server) policyRoutes(m *http.ServeMux) {
	m.Handle("POST /api/policy/evaluate", s.authz(auth.CapReadAudit, s.evaluatePolicy))
	m.Handle("POST /api/policy/simulate", s.authz(auth.CapReadAudit, s.simulatePolicy))
}

// liveEngine is the policy in force on this replica, or nil when the MCP front
// door is off (no broker, no policy).
func (s *Server) liveEngine() *policy.Engine {
	if s.opts.Broker == nil {
		return nil
	}
	return s.opts.Broker.Engine()
}

type verdict struct {
	Effect string `json:"effect"`
	RuleID string `json:"rule_id"`
	Scope  string `json:"scope,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Monitored are the monitor rules that matched and decided nothing,
	// Tainted that the verdict is an allow a tainted run's privileged call
	// turned into an approval, and Budget the deciding rule's (Phase 64). A
	// what-if spends no budget.
	Monitored []string       `json:"monitored,omitempty"`
	Tainted   bool           `json:"tainted,omitempty"`
	Budget    *policy.Budget `json:"budget,omitempty"`
}

func verdictOf(d policy.Decision) verdict {
	v := verdict{Effect: string(d.Effect), RuleID: d.RuleID, Scope: d.Scope, Reason: d.Reason, Tainted: d.Tainted, Budget: d.Budget}
	for _, m := range d.Monitored {
		v.Monitored = append(v.Monitored, m.RuleID)
	}
	return v
}

// evaluatePolicy answers what the live policy would say to one call, judged
// exactly as ProcessCall judges it: same caller projection, same argument cap,
// same schema gate before policy. Nothing runs and nothing is chained.
func (s *Server) evaluatePolicy(w http.ResponseWriter, r *http.Request) {
	eng := s.liveEngine()
	if eng == nil {
		writeError(w, http.StatusServiceUnavailable, "no policy in force: the MCP front door is off")
		return
	}
	var in struct {
		Agent string         `json:"agent"`
		Tool  string         `json:"tool"`
		Args  map[string]any `json:"args"`
		// Delegation judges the call as the child of that delegation would
		// make it (Phase 31): delegator, chain, root owner and subset come
		// from the stored row, never from the request.
		Delegation int64 `json:"delegation"`
		// User judges the call as made in a session for that human (Phase
		// 47): what caller.user would be. A what-if the asker supplies; with a
		// delegation the row's own user is the one that counts.
		User string `json:"user"`
		// Session judges the call as made in that run (Phase 64): the run's
		// taint and what already ran in it are what a rule reads across
		// calls. Left out, the call is judged in a run where nothing ran.
		Session string `json:"session"`
		// Proof judges the call as made with a proof of possession (Phase
		// 65): "dpop", "mtls" (PAMv2's Phase 19), or left out for a bearer.
		// What caller.proof would be.
		Proof string `json:"proof"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !broker.ValidToolName(in.Tool) {
		writeError(w, http.StatusBadRequest, "tool name must match ^[A-Za-z0-9_-]{1,64}$")
		return
	}
	// No rule decides a reserved tool (Phase 45), so the implicit deny an
	// evaluation would answer is not what the front door does.
	if policy.ReservedTool(in.Tool) {
		writeError(w, http.StatusBadRequest, in.Tool+" is answered without policy: an agent may always collect or withdraw a call it parked")
		return
	}
	var del *store.Delegation
	if in.Delegation != 0 {
		d, err := s.store.GetDelegation(r.Context(), in.Delegation)
		if err != nil {
			writeError(w, storeStatus(err), "delegation not found")
			return
		}
		if a := strings.TrimSpace(in.Agent); a != "" && a != d.Child {
			writeError(w, http.StatusBadRequest, "agent must be the delegation's child (or omitted)")
			return
		}
		del, in.Agent = d, d.Child
	}
	k, err := s.store.GetAgentKeyByName(r.Context(), strings.TrimSpace(in.Agent))
	if err != nil {
		writeError(w, storeStatus(err), "agent not found")
		return
	}
	if len(in.User) > jwtid.MaxUserLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("user is at most %d bytes", jwtid.MaxUserLen))
		return
	}
	if in.Args == nil {
		in.Args = map[string]any{}
	}
	if capBytes := s.opts.Broker.ArgCap(); capBytes > 0 {
		if raw, _ := json.Marshal(in.Args); len(raw) > capBytes {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("arguments exceed %d-byte limit", capBytes))
			return
		}
	}
	// The identity is rebuilt from the stored key row, never from the request:
	// the owner and every attribute policy may read come from the registry.
	id := &agentid.Identity{AgentName: k.Name, OnBehalfOf: k.Owner, KeyID: k.ID, AgentKind: k.Kind, Environment: k.Environment, Purpose: k.Purpose, Kind: agentid.KindOf(k), User: in.User}
	if in.User != "" {
		// The issuer that would vouch for that user is the one the agent is
		// bound to: a person's token reaches PAMvMCP only through an agent
		// bound to its issuer (gap G63).
		id.UserIssuer = s.userIssuerOf(k)
	}
	if del != nil {
		if id, err = agentid.DelegatedIdentity(r.Context(), s.store, del); err != nil {
			writeError(w, http.StatusConflict, "the delegation's chain no longer resolves")
			return
		}
		if in.User != "" && in.User != id.User {
			writeError(w, http.StatusBadRequest, "user must be the delegation's own (or omitted): a delegation carries the user of the session it was minted in")
			return
		}
	}
	switch in.Proof {
	case "", "none":
	case agentid.ProofDPoP, agentid.ProofMTLS: // mtls: an X.509-SVID (PAMv2's Phase 19)
		id.Proven, id.ProofMethod = true, in.Proof
	default:
		writeError(w, http.StatusBadRequest, "proof is dpop or mtls, or left out")
		return
	}
	var v verdict
	if !id.MayUse(in.Tool) {
		v = verdict{Effect: string(policy.EffectDeny), Reason: broker.ReasonNotDelegated}
	} else if tool, known := s.opts.Broker.Registry().Get(in.Tool); known {
		if err := broker.ValidateArgs(tool, in.Args); err != nil {
			v = verdict{Effect: evaluateEffectRefused, Reason: err.Error()}
		}
	}
	if v.Effect == "" {
		// The record and the run's state are read as the broker reads them
		// (Phase 64); unreadable, there is no verdict to give.
		d, err := s.opts.Broker.DecideAt(r.Context(), eng, id, in.Session, in.Tool, in.Args, time.Time{})
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "the state policy reads is unavailable; nothing was judged")
			return
		}
		v = verdictOf(d)
	}
	p := principalFrom(r.Context())
	detail := fmt.Sprintf("agent:%s tool:%s effect:%s rule:%s", broker.Field(k.Name, 64), broker.Field(in.Tool, 64), v.Effect, broker.Field(v.RuleID, 64))
	if id.User != "" {
		detail += " as_user:" + broker.Field(id.User, broker.MaxUserRunes)
	}
	if del != nil {
		detail += fmt.Sprintf(" delegation:%d actor_chain:%s", del.ID, del.ActorChain)
	}
	s.audit(r.Context(), p.Name, ActionPolicyEvaluated, detail)
	writeJSON(w, http.StatusOK, v)
}

type simulationChange struct {
	CallID string    `json:"call_id"`
	TS     time.Time `json:"ts"`
	Agent  string    `json:"agent"`
	Tool   string    `json:"tool"`
	From   verdict   `json:"from"`
	To     verdict   `json:"to"`
}

type simulation struct {
	Rows           int                `json:"rows"`
	Skipped        int                `json:"skipped"`
	Changed        int                `json:"changed"`
	Changes        []simulationChange `json:"changes"`
	UnmatchedRules []string           `json:"unmatched_rules"`
}

// simulatePolicy loads a candidate policy with the live loader and replays the
// recorded verdict rows through the live and the candidate engine. The
// candidate never touches the engine in force: a bad file is a 400 and the
// fleet keeps deciding as before.
func (s *Server) simulatePolicy(w http.ResponseWriter, r *http.Request) {
	live := s.liveEngine()
	if live == nil {
		writeError(w, http.StatusServiceUnavailable, "no policy in force: the MCP front door is off")
		return
	}
	var in struct {
		Policy string `json:"policy"`
		Since  string `json:"since"`
		Limit  int    `json:"limit"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cand, err := policy.Load(strings.NewReader(in.Policy))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var since time.Time
	if in.Since != "" {
		since, err = time.Parse(time.RFC3339, in.Since)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since must be RFC 3339")
			return
		}
	}
	limit := in.Limit
	switch {
	case limit <= 0:
		limit = simulateDefaultLimit
	case limit > simulateMaxLimit:
		limit = simulateMaxLimit
	}

	sim, err := s.rehearse(r.Context(), live, cand, since, time.Time{}, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	p := principalFrom(r.Context())
	s.audit(r.Context(), p.Name, ActionPolicySimulated, fmt.Sprintf("rows:%d skipped:%d changed:%d candidate_rules:%d unmatched:%d", sim.Rows, sim.Skipped, sim.Changed, len(cand.Rules()), len(sim.UnmatchedRules)))
	writeJSON(w, http.StatusOK, sim)
}

// rehearse replays the recorded verdict rows from since (all when zero) up to
// until (to the end when zero) through the policy in force and a candidate,
// and reports where they differ and which candidate rules nothing matched. It
// is the rehearsal of POST /api/policy/simulate and of the least policy
// (Phase 59).
func (s *Server) rehearse(ctx context.Context, live, cand *policy.Engine, since, until time.Time, limit int) (simulation, error) {
	sim := simulation{Changes: []simulationChange{}, UnmatchedRules: []string{}}
	matched := map[string]bool{}
	registry := map[string][4]string{} // agent name -> {agent kind, environment, identity kind, purpose}, one lookup each
	issuers := map[string]string{}     // root agent name -> the user issuer it is bound to (gap G63)
	var after int64
walk:
	for {
		evs, err := s.store.ListChainAfter(ctx, after, simulatePage)
		if err != nil {
			return simulation{}, err
		}
		if len(evs) == 0 {
			break
		}
		for _, ev := range evs {
			after = ev.ID
			if !until.IsZero() && !ev.TS.Before(until) {
				break walk
			}
			if !verdictActions[ev.Action] || (!since.IsZero() && ev.TS.Before(since)) {
				continue
			}
			f := broker.ParseFields(ev.Detail)
			if _, approved := f["approver"]; approved && ev.Action == broker.ActionToolCallRequested {
				continue // the execution of a parked call, counted at its pending row
			}
			if ev.Action == broker.ActionToolCallDenied && f["reason"] == broker.ReasonNotDelegated {
				continue // refused before policy: outside a delegated subset (Phase 31)
			}
			if sim.Rows == limit {
				break walk
			}
			sim.Rows++
			var args map[string]any
			raw, err := s.store.GetCallArgs(ctx, f["args_sha256"])
			if err != nil || json.Unmarshal(raw, &args) != nil {
				sim.Skipped++
				continue
			}
			// The chain names the agent and its owner; neither the registry
			// attributes nor the identity kind is recorded, so the replay applies
			// the agent's CURRENT kind and environment (Phase 19) and whether it
			// is bound to a workload identity (Phase 26, gap G44), looked up once
			// per agent. An agent no longer in the registry replays as a key.
			id := &agentid.Identity{AgentName: ev.Actor, OnBehalfOf: ev.OnBehalfOf}
			c, ok := registry[ev.Actor]
			if !ok {
				c = [4]string{"", "", agentid.KindKey, ""}
				if k, err := s.store.GetAgentKeyByName(ctx, ev.Actor); err == nil {
					c = [4]string{k.Kind, k.Environment, agentid.KindOf(k), k.Purpose}
				}
				registry[ev.Actor] = c
			}
			id.AgentKind, id.Environment, id.Kind, id.Purpose = c[0], c[1], c[2], c[3]
			// A delegated call (Phase 31) replays as delegated, with the
			// delegator and the chain its row recorded.
			if chain := agentid.SplitChain(f["actor_chain"]); len(chain) >= 2 {
				id.Kind, id.ActorChain, id.Delegator = agentid.KindDelegated, chain, chain[len(chain)-2]
			}
			// A call made for a human (Phase 47) replays for that human: the
			// row holds the whole name, so caller.user is what it was. The row
			// does not hold the issuer; it is the binding of the agent whose
			// session carried the user, the root of a delegated call's chain
			// (gap G63), as it is now, like the registry attributes above.
			id.User = f["user"]
			// And as proven, when it was (Phase 65), and how (PAMv2's Phase
			// 19: an X.509-SVID's handshake is mtls).
			switch f["proof"] {
			case agentid.ProofDPoP, agentid.ProofMTLS:
				id.Proven, id.ProofMethod = true, f["proof"]
			}
			if id.User != "" {
				root := ev.Actor
				if len(id.ActorChain) > 0 {
					root = id.ActorChain[0]
				}
				issuer, seen := issuers[root]
				if !seen {
					if k, err := s.store.GetAgentKeyByName(ctx, root); err == nil {
						issuer = s.userIssuerOf(k)
					}
					issuers[root] = issuer
				}
				id.UserIssuer = issuer
			}
			// Each row is judged against the record as it stood when the row
			// was written, and the run as it was tainted then (Phase 64). A
			// record that cannot be read ends the replay: a rehearsal that
			// guessed would say a change is safe when it is not.
			dFrom, err := s.opts.Broker.DecideAt(ctx, live, id, ev.SessionID, f["tool"], args, ev.TS)
			if err != nil {
				return sim, err
			}
			dTo, err := s.opts.Broker.DecideAt(ctx, cand, id, ev.SessionID, f["tool"], args, ev.TS)
			if err != nil {
				return sim, err
			}
			from, to := verdictOf(dFrom), verdictOf(dTo)
			if to.RuleID != "" {
				matched[to.RuleID] = true
			}
			if from.Effect != to.Effect {
				sim.Changed++
				if len(sim.Changes) < simulateMaxChanges {
					sim.Changes = append(sim.Changes, simulationChange{CallID: f["call"], TS: ev.TS, Agent: ev.Actor, Tool: f["tool"], From: from, To: to})
				}
			}
		}
	}
	for _, rule := range cand.Rules() {
		if !matched[rule.ID] {
			sim.UnmatchedRules = append(sim.UnmatchedRules, rule.ID)
		}
	}
	return sim, nil
}

// userIssuerOf is the issuer that vouches for the users of k's sessions: the
// one k is bound to, when that issuer is declared `delegation: user`; "" for
// any other agent, whose sessions carry no user.
func (s *Server) userIssuerOf(k *store.AgentKey) string {
	if k == nil || !k.Bound() || s.opts.Issuers == nil || !s.opts.Issuers().UserDelegation(k.Issuer) {
		return ""
	}
	return k.Issuer
}
