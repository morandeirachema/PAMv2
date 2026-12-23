package api

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/activity"
	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/policy"
	"github.com/morandeirachema/pamv2/internal/agents/review"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

// Phase 59 — what each agent uses, and the least that would do. The activity
// map is computed from the chain on every read (internal/activity); so are
// the review findings it adds, and the least policy, which PAMvMCP proposes
// and rehearses and never applies. What each agent has ever used is kept
// apart (agent_usage), so its first use of a tool on a target, past its
// learning period, is a signal.

const (
	// maxActivityWindow bounds a period; maxActivityRows the chain rows one
	// map reads, so a request cannot make the server walk the whole chain.
	maxActivityWindow = 366 * 24 * time.Hour
	maxActivityRows   = 500_000
	activityPage      = 1000
	// defaultLearning is how long an agent's first uses are its baseline,
	// not a signal: from its creation, or from when usage began to be kept,
	// whichever is later.
	defaultLearning = 7 * 24 * time.Hour
	// usageSinceKey holds when usage began to be kept.
	usageSinceKey = "activity.usage_since"
)

// Privilege classes (BeyondTrust's levels, by what an agent may reach).
const (
	PrivilegeHighest      = "highest"      // runs commands or restarts, hands on or obtains authority
	PrivilegeHigh         = "high"         // reads or changes data through a bounded tool
	PrivilegeUndetermined = "undetermined" // calls an upstream tool whose effect PAMvMCP cannot know
	PrivilegeLow          = "low"          // the inventory and its own calls only
)

var (
	highestTools = []string{"ssh_exec", "winrm_exec", "k8s_rollout_restart", "delegate", "request_access"}
	highTools    = []string{"db_query", "http_call", "k8s_get", "k8s_logs"}
)

func (s *Server) activityRoutes() {
	s.mux.Handle("GET /api/activity", s.authz(auth.CapReadAudit, s.getActivity))
	s.mux.Handle("GET /api/activity/policy", s.authz(auth.CapReadAudit, s.getLeastPolicy))
	s.lineageRoutes() // PAMv2's Phase 36: one agent read whole
}

// agentActivity is one agent's line of the map, with what it may reach.
type agentActivity struct {
	// ID is the agent's, for its lineage; 0 for one the registry no longer
	// holds.
	ID int64 `json:"id,omitempty"`
	activity.Agent
	// Privilege is the class of the most an agent may reach; MayCall the
	// tools policy could ever allow it; Unused those it did not call in the
	// period.
	Privilege string   `json:"privilege"`
	MayCall   []string `json:"may_call"`
	Unused    []string `json:"unused_tools"`
	Owner     string   `json:"owner,omitempty"`
}

type activityView struct {
	Since  time.Time       `json:"since"`
	Until  time.Time       `json:"until"`
	Calls  int             `json:"calls"`
	Agents []agentActivity `json:"agents"`
}

// activityPeriod reads ?since= and ?until= (RFC 3339; the review period up to
// now by default), refusing a period that is empty, upside down or over a
// year long.
func (s *Server) activityPeriod(r *http.Request) (since, until time.Time, err error) {
	return s.periodOf(r.URL.Query().Get("since"), r.URL.Query().Get("until"))
}

// periodOf reads a period as activityPeriod does, from its two values.
func (s *Server) periodOf(sinceV, untilV string) (since, until time.Time, err error) {
	until = time.Now().UTC()
	if v := untilV; v != "" {
		if until, err = time.Parse(time.RFC3339, v); err != nil {
			return since, until, errors.New("until must be RFC 3339")
		}
	}
	since = until.Add(-s.reviewIdle())
	if v := sinceV; v != "" {
		if since, err = time.Parse(time.RFC3339, v); err != nil {
			return since, until, errors.New("since must be RFC 3339")
		}
	}
	if !since.Before(until) || until.Sub(since) > maxActivityWindow {
		return since, until, errors.New("the period must start before it ends and last at most 366 days")
	}
	return since.UTC(), until.UTC(), nil
}

// errActivityTooLarge is a period with more chain rows than one map reads.
var errActivityTooLarge = fmt.Errorf("the period holds more than %d chain rows: ask for a shorter one", maxActivityRows)

// activityMap maps the period's chain rows.
func (s *Server) activityMap(ctx context.Context, since, until time.Time) (*activity.Map, error) {
	evs, err := s.periodRows(ctx, since, until)
	if err != nil {
		return nil, err
	}
	return activity.Build(evs, since, until), nil
}

// periodRows reads the period's chain rows, page by page, oldest first.
func (s *Server) periodRows(ctx context.Context, since, until time.Time) ([]store.ChainEvent, error) {
	var evs []store.ChainEvent
	var after int64
	for {
		page, err := s.store.ListChainBetween(ctx, since, until, after, activityPage)
		if err != nil {
			return nil, err
		}
		evs = append(evs, page...)
		if len(evs) > maxActivityRows {
			return nil, errActivityTooLarge
		}
		if len(page) < activityPage {
			break
		}
		after = page[len(page)-1].ID
	}
	return evs, nil
}

// activityView is the map with every live agent on it, idle ones included,
// and what each may reach.
func (s *Server) activityView(ctx context.Context, m *activity.Map) (*activityView, error) {
	keys, err := s.store.ListAgentKeys(ctx)
	if err != nil {
		return nil, err
	}
	live := make([]string, 0, len(keys))
	for i := range keys {
		if keys[i].RetiredAt == nil {
			live = append(live, keys[i].Name)
		}
	}
	reach, err := s.reachOf(ctx, live...)
	if err != nil {
		return nil, err
	}
	v := &activityView{Since: m.Since, Until: m.Until, Calls: m.Calls, Agents: []agentActivity{}}
	seen := map[string]bool{}
	for i := range keys {
		if k := &keys[i]; k.RetiredAt == nil {
			seen[k.Name] = true
			v.Agents = append(v.Agents, s.activityOf(k, m, reach))
		}
	}
	// An agent on the record that is retired or gone is still shown.
	for _, a := range m.Agents {
		if !seen[a.Agent] {
			v.Agents = append(v.Agents, agentActivity{Agent: a, Privilege: PrivilegeLow, MayCall: []string{}, Unused: []string{}})
		}
	}
	sort.Slice(v.Agents, func(i, j int) bool { return v.Agents[i].Agent.Agent < v.Agents[j].Agent.Agent })
	return v, nil
}

// activityOf is one agent's line of the map: a retired agent may call and
// reach nothing.
func (s *Server) activityOf(k *store.AgentKey, m *activity.Map, r *reach) agentActivity {
	a := activity.Agent{Agent: k.Name, Users: []string{}, Uses: []activity.Use{}}
	if i := slices.IndexFunc(m.Agents, func(a activity.Agent) bool { return a.Agent == k.Name }); i >= 0 {
		a = m.Agents[i]
	}
	v := agentActivity{ID: k.ID, Agent: a, Privilege: PrivilegeLow, MayCall: []string{}, Unused: []string{}, Owner: k.Owner}
	if k.RetiredAt != nil {
		return v
	}
	v.MayCall = s.mayCall(k)
	for _, t := range v.MayCall {
		if !slices.ContainsFunc(a.Uses, func(u activity.Use) bool { return u.Tool == t }) {
			v.Unused = append(v.Unused, t)
		}
	}
	v.Privilege = r.classOf(k.Name, v.MayCall)
	return v
}

// mayCall is every tool policy could ever allow the agent, as tools/list
// would list it (reserved names left out: every agent may call them).
func (s *Server) mayCall(k *store.AgentKey) []string {
	id := &agentid.Identity{AgentName: k.Name, OnBehalfOf: k.Owner, KeyID: k.ID, AgentKind: k.Kind, Environment: k.Environment, Purpose: k.Purpose, Kind: agentid.KindOf(k)}
	out := []string{}
	for _, t := range s.opts.Broker.ToolsFor(id) {
		out = append(out, t.Name())
	}
	sort.Strings(out)
	return out
}

// reach is what agents may reach now, and what the answer was read from.
type reach struct {
	of      map[string][]auth.Reach // agent -> each target it may reach, and why
	targets map[int64]*store.Target // the targets this program serves
	grants  []store.TargetGrant     // every grant that names an agent, live or not
}

// reachOf is what each of the agents may reach. In pam-server it is the
// server's answer (PAMv2's Phase 36): a grant to the agent or to the role
// agent, its safe, or a label rule; without a door (this package's own
// tests), the live grants that name it. Until Phase 36 it was the grants that
// name it in pam-server too, and an agent admitted another way read as one
// that reaches nothing.
func (s *Server) reachOf(ctx context.Context, agents ...string) (*reach, error) {
	targets, err := s.store.ListTargets(ctx)
	if err != nil {
		return nil, err
	}
	r := &reach{of: map[string][]auth.Reach{}, targets: map[int64]*store.Target{}}
	for i := range targets {
		r.targets[targets[i].ID] = &targets[i]
	}
	if r.grants, err = s.store.ListGrants(ctx, 0); err != nil {
		return nil, err
	}
	if door := s.opts.ServerDoor; door != nil {
		r.of, err = door.Reach(ctx, agents)
		return r, err
	}
	now := time.Now()
	for _, g := range r.grants {
		t := r.targets[g.TargetID]
		if t == nil || !g.Live(now) || !slices.Contains(agents, g.Agent) {
			continue
		}
		r.of[g.Agent] = append(r.of[g.Agent], auth.Reach{Target: serverstore.Target{ID: t.ID, Name: t.Name, Protocol: t.Kind},
			Via: auth.ReachViaGrant, SubjectType: serverstore.GrantSubjectAgent, Subject: g.Agent})
	}
	return r, nil
}

// classOf is an agent's privilege class: the highest class of a tool it may
// call and can reach. A tool that acts on a target is reached only where the
// agent is admitted to one; delegate and request_access need none; an
// upstream tool needs its upstream.
func (r *reach) classOf(agent string, may []string) string {
	held := map[string]bool{}
	for _, rc := range r.of[agent] {
		if r.targets[rc.Target.ID] != nil { // of a kind an agent's tool opens
			held[rc.Target.Name] = true
		}
	}
	targeted := len(held) > 0
	class := PrivilegeLow
	rank := map[string]int{PrivilegeLow: 0, PrivilegeHigh: 1, PrivilegeUndetermined: 2, PrivilegeHighest: 3}
	raise := func(c string) {
		if rank[c] > rank[class] {
			class = c
		}
	}
	for _, t := range may {
		switch {
		case t == "delegate" || t == "request_access":
			raise(PrivilegeHighest)
		case slices.Contains(highestTools, t) && targeted:
			raise(PrivilegeHighest)
		case slices.Contains(highTools, t) && targeted:
			raise(PrivilegeHigh)
		case strings.Contains(t, "__") && held[t[:strings.Index(t, "__")]]:
			raise(PrivilegeUndetermined)
		}
	}
	return class
}

func (s *Server) getActivity(w http.ResponseWriter, r *http.Request) {
	since, until, err := s.activityPeriod(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m, err := s.activityMap(r.Context(), since, until)
	if errors.Is(err, errActivityTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	v, err := s.activityView(r.Context(), m)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// getLeastPolicy is GET /api/activity/policy: the narrowest policy that would
// have allowed what the period recorded, rehearsed on the same record.
func (s *Server) getLeastPolicy(w http.ResponseWriter, r *http.Request) {
	live := s.liveEngine()
	if live == nil {
		writeError(w, http.StatusServiceUnavailable, "no policy in force: the MCP front door is off")
		return
	}
	since, until, err := s.activityPeriod(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m, err := s.activityMap(r.Context(), since, until)
	if errors.Is(err, errActivityTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	p := activity.Propose(m, live.Rules())
	p.Taint = live.Taint() // carried as it is: a proposal without it would be wider (Phase 64)
	header := fmt.Sprintf("The narrowest policy that would have allowed what was done from %s to %s,\n"+
		"proposed by the agent broker from the record and never applied by it: rehearse it, read it,\n"+
		"and adopt it only by editing the policy file. %d executed call(s); %d rule(s) narrowed, %d refused.",
		since.Format(time.RFC3339), until.Format(time.RFC3339), p.Calls, p.Narrowed, p.Refused)
	text, err := p.YAML(header)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rendering the proposal failed")
		return
	}
	cand, err := policy.Load(strings.NewReader(text))
	if err != nil {
		s.log.Error("the least policy does not load; not offered", "err", err)
		writeError(w, http.StatusInternalServerError, "the proposal does not load as a policy")
		return
	}
	sim, err := s.rehearse(r.Context(), live, cand, since, until, simulateMaxLimit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"since": since, "until": until, "calls": p.Calls, "narrowed": p.Narrowed, "refused": p.Refused,
		"policy": text, "rehearsal": sim})
}

// onUsed is the broker's hook after every executed call: what the agent used
// is kept, and its first use of a tool on a target past its learning period
// is recorded (agent.first_use) and counted by the risk score.
func (s *Server) onUsed(ctx context.Context, id *agentid.Identity, c broker.Call, callID string) {
	target, _ := c.Args["target"].(string)
	now := time.Now().UTC()
	first, err := s.store.NoteUse(ctx, id.AgentName, c.Tool, target, now)
	if err != nil {
		s.log.Error("agent usage not kept", "agent", id.AgentName, "tool", c.Tool, "err", err)
		return
	}
	if !first {
		return
	}
	learning, err := s.learning(ctx, id.AgentName, now)
	if err != nil {
		s.log.Error("whether an agent is still learning could not be read; no first-use signal", "agent", id.AgentName, "err", err)
		return
	}
	if learning {
		return
	}
	detail := fmt.Sprintf("call:%s agent:%s tool:%s", callID, id.AgentName, broker.Field(c.Tool, 64))
	if target != "" {
		detail += " target:" + broker.Field(target, 64)
	}
	s.audit(ctx, id.AgentName, store.ActionAgentFirstUse, detail+broker.UserField(id))
	s.riskCheck(ctx, id.AgentName)
}

// learning reports whether an agent's first uses are still its baseline.
func (s *Server) learning(ctx context.Context, agent string, now time.Time) (bool, error) {
	since, err := s.usageSince(ctx, now)
	if err != nil {
		return false, err
	}
	start := since
	if k, err := s.store.GetAgentKeyByName(ctx, agent); err == nil && k.CreatedAt.After(start) {
		start = k.CreatedAt
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	period := s.opts.UsageLearning
	if period == 0 {
		period = defaultLearning
	}
	return now.Before(start.Add(period)), nil
}

// usageSince is when usage began to be kept: written once, by the first call
// any replica saw execute.
func (s *Server) usageSince(ctx context.Context, now time.Time) (time.Time, error) {
	v, err := s.store.GetSetting(ctx, usageSinceKey)
	if errors.Is(err, store.ErrNotFound) {
		if err := s.store.SwapSetting(ctx, usageSinceKey, "", now.Format(time.RFC3339Nano)); err != nil && !errors.Is(err, store.ErrConflict) {
			return time.Time{}, err
		}
		v, err = s.store.GetSetting(ctx, usageSinceKey)
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, v)
}

// usageFindings are the access review's least-privilege findings (Phase 59),
// from the review period's activity: a rule of the policy in force no call
// matched, and an agent with tools it may call and did not.
func (s *Server) usageFindings(ctx context.Context, now time.Time) ([]review.Finding, error) {
	live := s.liveEngine()
	if live == nil || s.opts.Broker == nil {
		return nil, nil
	}
	m, err := s.activityMap(ctx, now.Add(-s.reviewIdle()), now)
	if err != nil {
		return nil, err
	}
	days := int(s.reviewIdle().Hours() / 24)
	matched := map[string]bool{}
	for _, a := range m.Agents {
		for _, u := range a.Uses {
			matched[u.Rule] = true
		}
	}
	var out []review.Finding
	for _, r := range live.Rules() {
		if matched[r.ID] {
			continue
		}
		out = append(out, review.Finding{Kind: review.KindRuleUnmatched, Subject: "rule " + r.ID, ID: RuleFindingID(r.ID),
			Evidence: fmt.Sprintf("no call matched rule %s (%s, %s) in %d days", r.ID, orAny(r.Tool), r.Effect, days),
			Suggest:  "remove or narrow the rule in the policy file; GET /api/activity/policy proposes, POST /api/policy/simulate rehearses"})
	}
	v, err := s.activityView(ctx, m)
	if err != nil {
		return nil, err
	}
	keys, err := s.store.ListAgentKeys(ctx)
	if err != nil {
		return nil, err
	}
	ids := map[string]int64{}
	for _, k := range keys {
		ids[k.Name] = k.ID
	}
	for _, a := range v.Agents {
		id, live := ids[a.Agent.Agent]
		if !live || len(a.Unused) == 0 {
			continue
		}
		out = append(out, review.Finding{Kind: review.KindToolUnused, Subject: "agent " + a.Agent.Agent, ID: id,
			Evidence: fmt.Sprintf("may call %s; did not in %d days", strings.Join(a.Unused, ", "), days),
			Suggest:  "narrow the policy for this agent; GET /api/activity/policy proposes the narrowest that keeps what it did"})
	}
	return out, nil
}

func orAny(tool string) string {
	if tool == "" {
		return "any tool"
	}
	return tool
}

// RuleFindingID is the subject id a finding about a policy rule is certified
// under: a rule has a name, not a row, so the id is the first 63 bits of the
// SHA-256 of its name, stable for as long as the rule keeps it.
func RuleFindingID(rule string) int64 {
	sum := sha256.Sum256([]byte(rule))
	return int64(binary.BigEndian.Uint64(sum[:8]) >> 1)
}
