package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// registerTools populates the broker registry with the operations exposed to
// agents. Each tool re-checks the agent's grants inside Execute: an agent that
// may not reach a target has no business being told the target exists.
func (s *Server) registerTools(reg *broker.Registry) {
	reg.Register(&listTargetsTool{s: s})
	reg.Register(&listCredentialsTool{s: s})
	reg.Register(&sshExecTool{s: s})
	reg.Register(&dbQueryTool{s: s})
	reg.Register(&httpCallTool{s: s})
	reg.Register(&k8sGetTool{s: s})
	reg.Register(&k8sLogsTool{s: s})
	reg.Register(&k8sRolloutRestartTool{s: s})
	reg.Register(&winrmExecTool{s: s})
	reg.Register(&requestAccessTool{s: s})
	reg.Register(&releaseAccessTool{s: s})
	reg.Register(&delegateTool{s: s})
	reg.Register(&planTool{s: s}) // Phase 58: approve the plan, not each call
}

// errNotAuthorized is the one refusal every tool gives for a target the agent
// is not granted — the same whether the target exists or not would be nicer,
// but a target name that is also a policy value cannot be hidden from a rule.
var errNotAuthorized = errors.New("agent not authorized for target")

// grantHolders is every agent whose grant a target needs for this call: the
// presenter, and for a delegated identity every agent its authority passed
// through (Phase 31), so a delegation never reaches a target an agent above
// the child could not. Outside an execution it is the agent alone.
func grantHolders(ctx context.Context, agent string) []string {
	if id := broker.IdentityOf(ctx); id.Delegated() && id.AgentName == agent {
		return id.ActorChain
	}
	return []string{agent}
}

// agentTargets returns the targets the agent is granted (every holder, for a
// delegated call), in store order. Grants are stored target-side, so this is
// one pass over the grant table.
func (s *Server) agentTargets(ctx context.Context, agent string) ([]store.Target, error) {
	if door := s.opts.ServerDoor; door != nil {
		return s.serverAgentTargets(ctx, door, agent)
	}
	grants, err := s.store.ListGrants(ctx, 0)
	if err != nil {
		return nil, err
	}
	holders := grantHolders(ctx, agent)
	now := time.Now()
	held := map[int64]map[string]bool{}
	for _, g := range grants {
		if g.Live(now) && slices.Contains(holders, g.Agent) {
			if held[g.TargetID] == nil {
				held[g.TargetID] = map[string]bool{}
			}
			held[g.TargetID][g.Agent] = true
		}
	}
	all, err := s.store.ListTargets(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]store.Target, 0, len(held))
	for _, t := range all {
		// A disabled target is not listed, whatever grants name it (Phase 46).
		if len(held[t.ID]) == len(holders) && !t.Disabled() {
			out = append(out, t)
		}
	}
	return out, nil
}

// grantedTarget resolves a target by name and checks the agent's grant (every
// holder's, for a delegated call). A grant past its expiry is absent (Phase
// 23), whether or not the sweep has deleted the row yet; a live one is stamped
// as used at most once a minute.
//
// A target a human disabled (Phase 46) is absent too, and answers with the
// same refusal. The grants are checked first, so an agent that holds none
// learns nothing and its probe stays its own; an agent that would have got
// through is refused by the stop, which the record says and no risk score
// counts (targetStopped). The grant is not stamped: it was not used.
func (s *Server) grantedTarget(ctx context.Context, agent, name string) (*store.Target, error) {
	t, err := s.store.GetTargetByName(ctx, name)
	if err != nil {
		return nil, errNotAuthorized
	}
	if door := s.opts.ServerDoor; door != nil {
		return s.serverGrantedTarget(ctx, door, agent, t)
	}
	grants, err := s.store.ListGrants(ctx, t.ID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var used []store.TargetGrant
	for _, holder := range grantHolders(ctx, agent) {
		i := slices.IndexFunc(grants, func(g store.TargetGrant) bool { return g.Agent == holder && g.Live(now) })
		if i < 0 {
			return nil, errNotAuthorized
		}
		used = append(used, grants[i])
	}
	if t.Disabled() {
		return nil, targetStopped(errNotAuthorized, t)
	}
	for _, g := range used {
		if g.LastUsedAt == nil || now.Sub(*g.LastUsedAt) >= time.Minute {
			_ = s.store.TouchGrant(ctx, g.ID, now)
		}
	}
	return t, nil
}

type listTargetsTool struct{ s *Server }

func (t *listTargetsTool) Name() string { return "list_targets" }
func (t *listTargetsTool) Description() string {
	return "List the targets this agent is granted access to (name, kind, host; a database's port and name; an http target's url and allow list; a k8s target's url and the namespaces this agent's grant names; a winrm target's endpoint). Nothing else is visible."
}
func (t *listTargetsTool) InputSchema() map[string]string { return map[string]string{} }
func (t *listTargetsTool) Capability() auth.Capability    { return auth.CapReadInventory }
func (t *listTargetsTool) Execute(ctx context.Context, p *auth.Principal, _ broker.Args) (broker.Result, error) {
	ts, err := t.s.agentTargets(ctx, p.Name)
	if err != nil {
		return broker.Result{}, fmt.Errorf("inventory unavailable: %w", err)
	}
	out := make([]map[string]any, 0, len(ts))
	for _, x := range ts {
		row := map[string]any{"name": x.Name, "kind": x.Kind}
		switch x.Kind {
		case store.TargetKindSSH:
			row["host"], row["port"] = x.Host, x.Port
		case store.TargetKindMCP:
			row["url"] = x.URL
		case store.TargetKindPostgres, store.TargetKindMSSQL, store.TargetKindMySQL:
			row["host"], row["port"], row["database"] = x.Host, x.Port, x.Database
		case store.TargetKindHTTP:
			// The allow list is the agent's map of what it may ask for.
			row["url"], row["allow"] = x.URL, x.Allow
		case store.TargetKindK8s:
			// So are the namespaces its grant names (Phase 40).
			ns, err := t.s.grantedNamespaces(ctx, p.Name, x.ID)
			if err != nil {
				return broker.Result{}, fmt.Errorf("inventory unavailable: %w", err)
			}
			if ns == nil {
				ns = []string{}
			}
			row["url"], row["namespaces"] = x.URL, ns
		case store.TargetKindWinRM:
			row["url"] = x.URL
		}
		out = append(out, row)
	}
	return broker.Result{Data: map[string]any{"targets": out}}, nil
}

type listCredentialsTool struct{ s *Server }

func (t *listCredentialsTool) Name() string { return "list_credentials" }
func (t *listCredentialsTool) Description() string {
	return "List credential metadata (id, username, kind) for one granted target. Never returns a secret."
}
func (t *listCredentialsTool) InputSchema() map[string]string {
	return map[string]string{"target": "string"}
}
func (t *listCredentialsTool) Capability() auth.Capability { return auth.CapReadInventory }
func (t *listCredentialsTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	name, _ := args["target"].(string)
	target, err := t.s.grantedTarget(ctx, p.Name, name)
	if err != nil {
		return broker.Result{}, err
	}
	cs, err := t.s.listableCredentials(ctx, p.Name, target)
	if err != nil {
		return broker.Result{}, fmt.Errorf("inventory unavailable: %w", err)
	}
	user := sessionUserOf(ctx)
	out := make([]map[string]any, 0, len(cs))
	for _, c := range cs {
		// A user's OAuth login is that user's (Phase 48), by `sub` and issuer
		// (gap G61): a session for someone else, the same `sub` from another
		// issuer included, or for nobody, is not shown that it exists.
		if c.Kind == store.CredOAuthLogin && c.ForUser != "" && !t.s.isLoginOf(&c, user) {
			continue
		}
		// Metadata only: SecretEnc never leaves this function. An ephemeral
		// credential is shown by its template, the name db_query's `username`
		// takes; the administrative login behind it is not the agent's business.
		user := c.Username
		if c.Kind == store.CredEphemeralRole || c.Kind == store.CredK8sTokenRequest {
			user = c.Template
		}
		out = append(out, map[string]any{"id": c.ID, "username": user, "kind": c.Kind})
	}
	return broker.Result{Data: map[string]any{"target": target.Name, "credentials": out}}, nil
}

// serverGrantedTarget is grantedTarget in pam-server, where the inventory is
// the server's (PAMv2's Phase 5): the server decides who reaches t, for every
// agent the authority passed through (a grant to it or to the role agent, its
// safe, label rules), and a target a person stopped is stopped as here. The
// grants that name the agent are touched as they are here.
func (s *Server) serverGrantedTarget(ctx context.Context, door ServerDoor, agent string, t *store.Target) (*store.Target, error) {
	for _, holder := range grantHolders(ctx, agent) {
		ok, err := door.Reaches(ctx, holder, t.Name)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errNotAuthorized
		}
	}
	if t.Disabled() {
		return nil, targetStopped(errNotAuthorized, t)
	}
	if grants, err := s.store.ListGrants(ctx, t.ID); err == nil {
		now := time.Now()
		for _, g := range grants {
			if g.Agent == agent && (g.LastUsedAt == nil || now.Sub(*g.LastUsedAt) >= time.Minute) {
				_ = s.store.TouchGrant(ctx, g.ID, now)
			}
		}
	}
	return t, nil
}

// serverAgentTargets is agentTargets in pam-server: the targets of this
// program's kinds the server lets the agent, and every agent the authority
// passed through, reach, unless a person stopped them.
func (s *Server) serverAgentTargets(ctx context.Context, door ServerDoor, agent string) ([]store.Target, error) {
	all, err := s.store.ListTargets(ctx)
	if err != nil {
		return nil, err
	}
	holders := grantHolders(ctx, agent)
	out := make([]store.Target, 0, len(all))
	for _, t := range all {
		if t.Disabled() {
			continue
		}
		reached := true
		for _, holder := range holders {
			ok, err := door.Reaches(ctx, holder, t.Name)
			if err != nil {
				return nil, err
			}
			reached = reached && ok
		}
		if reached {
			out = append(out, t)
		}
	}
	return out, nil
}
