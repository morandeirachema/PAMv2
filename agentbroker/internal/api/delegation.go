package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 31 — delegation chains. An orchestrating agent hands a registered
// child agent a short-lived bearer narrowed to tools it may call itself. The
// child authenticates as itself with the chain attached (agentid), every
// target needs the grant of every agent in the chain (grantHolders), the trail
// carries `actor_chain:`, four-eyes excludes every owner along it, and
// stopping any agent above the child stops the child.

// defaultDelegationMaxMinutes bounds a delegated bearer when
// PAM_DELEGATION_MAX_MIN is unset: long enough for one task, short enough
// that a leaked bearer is worth little.
const defaultDelegationMaxMinutes = 60

// maxDelegatedTools bounds the subset one delegation may name.
const maxDelegatedTools = 32

func (s *Server) delegationMaxMinutes() int {
	if s.opts.DelegationMaxMinutes > 0 {
		return s.opts.DelegationMaxMinutes
	}
	return defaultDelegationMaxMinutes
}

type delegateTool struct{ s *Server }

func (t *delegateTool) Name() string { return "delegate" }
func (t *delegateTool) Description() string {
	return "Mint a short-lived bearer for a registered sub-agent, narrowed to tools you may call yourself. " +
		"The sub-agent presents it on its own MCP session; its calls are recorded under it with you in the actor chain, " +
		"reach only targets both of you are granted, and stop when your own access stops. The bearer is returned once."
}
func (t *delegateTool) InputSchema() map[string]string { return map[string]string{} }
func (t *delegateTool) Capability() auth.Capability    { return auth.CapCallTool }

// RawSchema declares the tool subset as a real array (broker.RawSchemaTool):
// the gate refuses anything undeclared, an empty or over-long name, and more
// than maxDelegatedTools entries before policy sees the call.
func (t *delegateTool) RawSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"agent":   map[string]any{"type": "string", "maxLength": float64(63), "description": "the registered agent to delegate to"},
			"minutes": map[string]any{"type": "integer", "minimum": float64(1), "maximum": float64(t.s.delegationMaxMinutes()), "description": "how long the bearer lives"},
			"tools": map[string]any{"type": "array", "maxItems": float64(maxDelegatedTools), "description": "the tools the sub-agent may call, each one you may call",
				"items": map[string]any{"type": "string", "maxLength": float64(64)}},
		},
		"required":             []any{"agent", "minutes", "tools"},
		"additionalProperties": false,
	}
}

// CheckArgs bounds what the schema cannot (broker.ArgChecker): the window,
// a non-empty subset, and name shapes, so an unrunnable delegation is refused
// before policy and never parked.
func (t *delegateTool) CheckArgs(args broker.Args) error {
	minutes, err := intArg(args["minutes"])
	if err != nil || minutes < 1 || minutes > t.s.delegationMaxMinutes() {
		return fmt.Errorf("minutes must be 1 to %d", t.s.delegationMaxMinutes())
	}
	if agent, _ := args["agent"].(string); !nameRE.MatchString(agent) {
		return errors.New("agent must be a registered agent's name")
	}
	tools, err := toolList(args["tools"])
	if err != nil {
		return err
	}
	if len(tools) == 0 {
		return errors.New("tools must name at least one tool")
	}
	return nil
}

// toolList reads the subset the schema gate has already typed.
func toolList(v any) ([]string, error) {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, e := range raw {
		name, _ := e.(string)
		if !broker.ValidToolName(name) {
			return nil, errors.New("tools must be tool names (^[A-Za-z0-9_-]{1,64}$)")
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}

// errNoDelegate is the one refusal for a child that cannot receive a
// delegation: unknown, suspended, retired and bound-elsewhere read the same.
var errNoDelegate = errors.New("agent not available for delegation")

func (t *delegateTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	if err := t.CheckArgs(args); err != nil {
		return broker.Result{}, err
	}
	child, _ := args["agent"].(string)
	minutes, _ := intArg(args["minutes"])
	tools, _ := toolList(args["tools"])
	now := time.Now().UTC()

	// The delegator is re-read from the store, never trusted from the parked
	// row alone: an approval may land minutes after the request.
	parent, err := t.s.delegator(ctx, p.Name, now)
	if err != nil {
		return broker.Result{}, err
	}
	chain := parent.ActorChain
	if !parent.Delegated() {
		chain = []string{parent.AgentName}
	}
	links := len(chain) // the new delegation adds one link to the chain's own
	if links > agentid.MaxDelegationDepth {
		return broker.Result{}, fmt.Errorf("delegation depth limit reached (%d hops)", agentid.MaxDelegationDepth)
	}
	if links == agentid.MaxDelegationDepth && slices.Contains(tools, "delegate") {
		return broker.Result{}, errors.New("delegate cannot be handed on at the depth limit")
	}
	if slices.Contains(chain, child) {
		return broker.Result{}, errors.New("an agent cannot delegate to itself or to an agent already in its chain")
	}
	ck, err := t.s.store.GetAgentKeyByName(ctx, child)
	if err != nil || !ck.Active(now) || ck.Name != child {
		return broker.Result{}, errNoDelegate
	}

	// Never wider than the delegator: each tool exists, is in the delegator's
	// own subset, is one policy could ever let the delegator call, and a tool
	// bound to a target needs that target granted to every agent in the chain.
	caller := broker.CallerOf(parent)
	for _, name := range tools {
		// The two tools over a parked call are every agent's (Phase 45): a
		// delegation neither hands them out nor holds them back.
		if policy.ReservedTool(name) {
			return broker.Result{}, fmt.Errorf("tool %s needs no delegation: every agent may collect or withdraw a call it parked", name)
		}
		tool, known := t.s.opts.Broker.Registry().Get(name)
		if !known || !parent.MayUse(name) || !t.s.opts.Broker.Engine().MayEverAllow(caller, name) {
			return broker.Result{}, fmt.Errorf("tool %s cannot be delegated: the delegating agent may not call it", name)
		}
		if up, ok := tool.(*upstreamTool); ok {
			refusal := fmt.Errorf("tool %s cannot be delegated: the delegating agent may not call it", name)
			if !t.s.heldByAll(ctx, chain, up.target.ID, now) {
				return broker.Result{}, refusal
			}
			// A disabled target's tools are nobody's to hand on (Phase 46): the
			// same refusal, and the stop's rather than the delegator's.
			switch tgt, err := t.s.store.GetTarget(ctx, up.target.ID); {
			case err != nil:
				return broker.Result{}, refusal
			case tgt.Disabled():
				return broker.Result{}, targetStopped(refusal, tgt)
			}
		}
	}

	exp := now.Add(time.Duration(minutes) * time.Minute)
	if !parent.ExpiresAt.IsZero() && parent.ExpiresAt.Before(exp) {
		exp = parent.ExpiresAt.UTC()
	}
	if id := broker.IdentityOf(ctx); id != nil && !id.ExpiresAt.IsZero() && id.ExpiresAt.Before(exp) {
		exp = id.ExpiresAt.UTC() // a workload token's exp, when the call runs at once
	}
	if !exp.After(now) {
		return broker.Result{}, errors.New("the delegating identity expires too soon to delegate")
	}

	token := agentid.NewDelegationToken()
	d := &store.Delegation{
		TokenHash: auth.TokenHash(token), Parent: parent.AgentName, ParentDelegation: parent.Delegation, Child: child, Tools: tools,
		ActorChain: strings.Join(append(append([]string{}, chain...), child), ">"), RootOwner: parent.OnBehalfOf,
		CallID: broker.CallIDOf(ctx), ExpiresAt: exp,
		// The child acts for the human the root session is for (Phase 47): its
		// identity reads the user from this row, never from its own bearer.
		SessionUser: parent.User, SessionUserIssuer: parent.UserIssuer,
		// And through the actors the root session's token named (Phase 62).
		Actors: parent.Actors,
	}
	if err := t.s.store.CreateDelegation(ctx, d); err != nil {
		return broker.Result{}, errors.New("delegation could not be written")
	}
	by := grantIssuer(ctx)
	// The bearer is a credential: an issuance the trail cannot show does not
	// stand. The row is revoked again and the parent told nothing was handed out.
	if err := t.s.mustAudit(ctx, p.Name, store.ActionDelegationIssued, fmt.Sprintf("id:%d parent:%s child:%s actor_chain:%s tools:%s minutes:%d expires_at:%s root_owner:%s call:%s granted_by:%s",
		d.ID, d.Parent, d.Child, d.ActorChain, broker.Field(strings.Join(tools, ","), 200), minutes, exp.Format(time.RFC3339), broker.Field(d.RootOwner, 64), d.CallID, broker.Field(by, 64))); err != nil {
		_ = t.s.store.RevokeDelegation(ctx, d.ID, "system", now)
		return broker.Result{}, errors.New("audit log unavailable; nothing was delegated")
	}
	// Sensitive: the broker never cuts it short and never caches it; a parked
	// delegate's outcome rests sealed by the vault until it is collected.
	return broker.Result{Sensitive: true, Data: map[string]any{
		"delegation": d.ID, "agent": child, "token": token, "tools": tools, "actor_chain": d.ActorChain,
		"expires_at": exp.Format(time.RFC3339),
	}}, nil
}

// delegator rebuilds the executing caller from the registry: a delegated
// caller through its delegation (which must still resolve), anyone else from
// its key row, which must still be active.
func (s *Server) delegator(ctx context.Context, agent string, now time.Time) (*agentid.Identity, error) {
	id := broker.IdentityOf(ctx)
	if id == nil || id.AgentName != agent {
		return nil, errors.New("caller identity unavailable")
	}
	if id.Delegated() {
		fresh, err := agentid.CheckDelegation(ctx, s.store, id.Delegation, now)
		if err != nil {
			return nil, errors.New("the delegating identity is no longer valid")
		}
		return fresh, nil
	}
	k, err := s.store.GetAgentKey(ctx, id.KeyID)
	if err != nil || !k.Active(now) || k.Name != agent {
		return nil, errors.New("the delegating identity is no longer valid")
	}
	// The human behind the session is the executing identity's (Phase 47): it
	// came from the verified token, or from the parked call that kept it.
	fresh := &agentid.Identity{AgentName: k.Name, OnBehalfOf: k.Owner, KeyID: k.ID, AgentKind: k.Kind, Environment: k.Environment, Kind: agentid.KindOf(k), User: id.User, UserIssuer: id.UserIssuer, Actors: id.Actors,
		ProofRequired: id.ProofRequired, ProofJKT: id.ProofJKT, Proven: id.Proven}
	if k.ExpiresAt != nil {
		fresh.ExpiresAt = *k.ExpiresAt
	}
	return fresh, nil
}

// heldByAll reports whether every agent holds a live grant on the target.
func (s *Server) heldByAll(ctx context.Context, agents []string, targetID int64, now time.Time) bool {
	grants, err := s.store.ListGrants(ctx, targetID)
	if err != nil {
		return false
	}
	for _, a := range agents {
		if !slices.ContainsFunc(grants, func(g store.TargetGrant) bool { return g.Agent == a && g.Live(now) }) {
			return false
		}
	}
	return true
}

// --- the human side ---

func (s *Server) delegationRoutes() {
	s.mux.Handle("GET /api/delegations", s.authz(auth.CapReadAudit, s.listDelegations))
	s.mux.Handle("POST /api/delegations/{id}/revoke", s.authz(auth.CapApprove, s.revokeDelegation))
}

// listDelegations returns every delegation not yet swept, oldest first, with
// its computed status; `?agent=` keeps the rows whose chain names the agent.
// The bearer is never returned: only its row.
func (s *Server) listDelegations(w http.ResponseWriter, r *http.Request) {
	all, err := s.store.ListDelegations(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	agent := strings.TrimSpace(r.URL.Query().Get("agent"))
	out := make([]store.Delegation, 0, len(all))
	for _, d := range all {
		if agent == "" || slices.Contains(agentid.SplitChain(d.ActorChain), agent) {
			out = append(out, d)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// revokeDelegation ends one delegation and everything delegated under it:
// the bearers stop at their next request (the verifier walks the ancestry),
// and the parked calls made under any of them are withdrawn. The revocation
// stands even when the trail cannot record it (503 says so): re-opening
// access because a log write failed would be the wrong way round.
func (s *Server) revokeDelegation(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &in); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	p := principalFrom(r.Context())
	d, err := s.store.GetDelegation(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "delegation not found")
		return
	}
	if err := s.store.RevokeDelegation(r.Context(), id, p.Name, time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "delegation already revoked")
			return
		}
		writeError(w, storeStatus(err), "store error")
		return
	}
	subjects := []string{agentid.DelegationSubjectPrefix + strconv.FormatInt(id, 10)}
	below := 0
	if all, err := s.store.ListDelegations(r.Context()); err == nil {
		for _, sub := range descendants(all, id) {
			subjects = append(subjects, agentid.DelegationSubjectPrefix+strconv.FormatInt(sub, 10))
			below++
		}
	}
	parked := s.opts.Broker.WithdrawSubjects(r.Context(), subjects, "delegation revoked")
	if err := s.mustAudit(r.Context(), p.Name, store.ActionDelegationRevoked, fmt.Sprintf("id:%d parent:%s child:%s actor_chain:%s below:%d parked:%d reason:%s",
		d.ID, d.Parent, d.Child, d.ActorChain, below, parked, broker.Field(in.Reason, 160))); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the delegation was revoked but not recorded — record it again")
		return
	}
	d, _ = s.store.GetDelegation(r.Context(), id)
	writeJSON(w, http.StatusOK, map[string]any{"delegation": d, "below": below, "parked": parked})
}

// revokeDelegationsOf revokes every live delegation whose chain names the
// agent, as the agent is killed, retired or suspended for risk. The chain walk
// already makes those bearers useless while the agent is stopped; revoking
// them makes it permanent, so re-enabling the agent after an incident never
// brings back a bearer handed out before it. Returns how many were revoked.
func (s *Server) revokeDelegationsOf(ctx context.Context, agent, by string) int {
	all, err := s.store.ListDelegations(ctx)
	if err != nil {
		s.log.Error("delegations of a stopped agent not revoked; the chain check still refuses them", "agent", agent, "err", err)
		return 0
	}
	now, n := time.Now().UTC(), 0
	for _, d := range all {
		if d.Live(now) && slices.Contains(agentid.SplitChain(d.ActorChain), agent) && s.store.RevokeDelegation(ctx, d.ID, by, now) == nil {
			n++
		}
	}
	return n
}

// descendants returns every delegation issued, directly or not, under root.
func descendants(all []store.Delegation, root int64) []int64 {
	var out []int64
	frontier := []int64{root}
	for len(frontier) > 0 {
		var next []int64
		for _, d := range all {
			if slices.Contains(frontier, d.ParentDelegation) {
				out = append(out, d.ID)
				next = append(next, d.ID)
			}
		}
		frontier = next
	}
	return out
}

// SweepExpiredDelegations deletes every delegation past its expiry and audits
// each under actor "system" (`delegation.expired`); any replica may run it. A
// delegation past its expiry already authenticates nothing; the sweep only
// removes the row (and with it, anything nested under it).
func SweepExpiredDelegations(ctx context.Context, st store.Store, now time.Time) (int, error) {
	gone, err := st.SweepExpiredDelegations(ctx, now)
	for _, d := range gone {
		_ = st.AppendAudit(ctx, &store.AuditEvent{Actor: "system", Action: store.ActionDelegationExpired, Detail: fmt.Sprintf("id:%d parent:%s child:%s actor_chain:%s expires_at:%s",
			d.ID, d.Parent, d.Child, d.ActorChain, d.ExpiresAt.UTC().Format(time.RFC3339))})
	}
	return len(gone), err
}
