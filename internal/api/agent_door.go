package api

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// AgentDoor is this server's own door for an agent onto its inventory, for
// the agent broker running in this process (PAMv2's Phase 5, step 3). It is
// the tools this server's broker has always run for an agent, ssh_exec and
// winrm_exec, with every gate they apply: the target's grants and its safe,
// the protocol policy, an access request (which only a person's approval of
// the call stands in for), a required reason, credential-scoped grants,
// vendor contracts, the command guard, live supervision and the recording.
// The agent broker's policy, approvals and chain wrap the call; nothing here
// decides less than this server's broker did.
type AgentDoor struct {
	s     *Server
	tools map[string]agentTool
}

// agentTool is one of this server's tools for an agent, run through its door.
type agentTool interface {
	Execute(ctx context.Context, p *auth.Principal, args map[string]any) (agentResult, error)
}

// agentResult is what an agent tool hands back: data for the agent, and
// whether it is sensitive.
type agentResult struct {
	Data      map[string]any
	Sensitive bool
}

// approvedKey marks a call a person approved in the agent broker: it stands
// in for an access request or a typed reason (authorizeAgentTarget).
type approvedKey struct{}

func withApprovedByAPerson(ctx context.Context) context.Context {
	return context.WithValue(ctx, approvedKey{}, true)
}

func approvedByAPerson(ctx context.Context) bool {
	v, _ := ctx.Value(approvedKey{}).(bool)
	return v
}

// AgentDoor is the door for the agent broker that runs in this process.
func (s *Server) AgentDoor() *AgentDoor {
	return &AgentDoor{s: s, tools: map[string]agentTool{
		"ssh_exec":   &sshExecTool{s: s},
		"winrm_exec": &winrmExecTool{s: s},
	}}
}

// agentPrincipal is the agent as this server's gates read one: an agent
// role, named as the agent broker names it, so a grant to that name or to
// the agent role admits it.
func agentPrincipal(agent string) *auth.Principal {
	return &auth.Principal{Name: agent, Role: auth.RoleAgent}
}

// Reaches reports whether this server holds a target named name that the
// agent may reach. A target it may not reach is not told apart from one
// that does not exist, as on this server's own agent door.
//
// Only a grant reaches: one that names the agent (subject type agent), or
// the agent role. A target with no grant at all is open to anyone this
// server lets connect unless PAM_REQUIRE_TARGET_GRANT says otherwise; to an
// agent it never is (auth), because in the agent broker no grant means
// invisible and unreachable.
func (d *AgentDoor) Reaches(ctx context.Context, agent, name string) (bool, error) {
	t, err := d.s.findTarget(ctx, name)
	if err != nil || t == nil {
		return false, err
	}
	grants, err := d.s.store.EffectiveTargetGrants(ctx, t.ID)
	if err != nil {
		return false, err
	}
	personal, err := store.EffectiveSafePersonal(ctx, d.s.store, t)
	if err != nil {
		return false, err
	}
	return auth.CanAccessTargetAt(agentPrincipal(agent), grants, t.SafeID != nil, personal, auth.UngatedDeny, time.Now(), auth.ActionUse), nil
}

// Reach is Reaches for the whole estate and several agents at once (PAMv2's
// Phase 36): each agent's targets and the grant, safe or label rule that
// admits it to each, from one read of the estate, decided as Reaches decides.
func (d *AgentDoor) Reach(ctx context.Context, agents []string) (map[string][]auth.Reach, error) {
	var subjects []store.GrantSubject
	for _, a := range agents {
		subjects = append(subjects, auth.GrantSubjects(agentPrincipal(a))...)
	}
	estate, err := auth.LoadReachEstate(ctx, d.s.store, subjects)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]auth.Reach, len(agents))
	for _, a := range agents {
		reaches := []auth.Reach{}
		for _, rc := range estate.Reach(agentPrincipal(a), auth.UngatedDeny) {
			// The estate also counts a grant that only lets a secret be taken
			// out; an agent opens a target by a grant to use it, as Reaches asks.
			if slices.Contains(rc.Permissions, store.SafePermUse) {
				reaches = append(reaches, rc)
			}
		}
		out[a] = reaches
	}
	return out, nil
}

// Admission is what the server's gates admit an agent to on one of its
// targets: the target, and the credentials there the agent may use, in id
// order, each one past the vendor contract its login account needs.
type Admission struct {
	Target      *store.Target
	Credentials []store.Credential
}

// Admit applies to the agent and the target of that name every gate this
// server puts on a target or a credential for an agent (PAMv2's Phase 5):
// grants and safes (only a grant naming the agent or its role reaches), the
// protocol policy, an access request or a typed reason, which only a person's
// approval of the call stands in for (approvedBy, "" when nobody approved
// it), credential-scoped grants, and vendor contracts. A one-time access
// request is spent by the admission. It is the door the agent broker's tools
// ask before they open a credential on a target this server holds.
func (d *AgentDoor) Admit(ctx context.Context, agent, name, approvedBy string) (*Admission, error) {
	p := agentPrincipal(agent)
	ctx = withPrincipal(ctx, p)
	if approvedBy != "" {
		ctx = withApprovedByAPerson(ctx)
	}
	target, err := d.s.authorizeAgentTarget(ctx, p, name, "")
	if err != nil {
		return nil, err
	}
	// A person's stop of the target for agents, read again here as Exec reads
	// it (finding DK): the agent broker reads it before it asks, and a stop
	// placed in between must hold for db_query, http_call, the Kubernetes
	// tools and an upstream's as it does for ssh_exec (audit of 2026-12-10).
	if target.DisabledAt != nil {
		return nil, fmt.Errorf("agent not authorized for target %q", name)
	}
	creds, err := d.s.store.ListCredentials(ctx, target.ID, 0, 0)
	if err != nil {
		return nil, err
	}
	var refusal error
	adm := &Admission{Target: target}
	for _, c := range store.LoginCredentials(creds) { // never a vaulted file or a TOTP seed
		ok, err := d.s.agentCanUseCredential(ctx, p, target, &c.ID, auth.ActionUse)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if err := d.s.vendorGateAgent(ctx, p, target, c.Username); err != nil {
			refusal = err
			continue
		}
		adm.Credentials = append(adm.Credentials, c)
	}
	if len(adm.Credentials) == 0 {
		if refusal != nil {
			return nil, refusal
		}
		return nil, fmt.Errorf("agent not authorized for any credential on target %q", name)
	}
	return adm, nil
}

// AdmitIDs is Admit for the agent broker, in plain types: the ids of the
// credentials on the target the agent may use (PAMv2's Phase 5).
func (d *AgentDoor) AdmitIDs(ctx context.Context, agent, name, approvedBy string) ([]int64, error) {
	adm, err := d.Admit(ctx, agent, name, approvedBy)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(adm.Credentials))
	for _, c := range adm.Credentials {
		ids = append(ids, c.ID)
	}
	return ids, nil
}

// UsableIDs answers the ids of the credentials on the target that the agent's
// grants cover (a credential-scoped grant covers its own), and nothing more:
// no access request is asked for or spent, no secret is opened. It is for a
// listing; a tool asks AdmitIDs.
func (d *AgentDoor) UsableIDs(ctx context.Context, agent, name string) ([]int64, error) {
	p := agentPrincipal(agent)
	target, err := d.s.findTarget(ctx, name)
	if err != nil || target == nil {
		return nil, err
	}
	creds, err := d.s.store.ListCredentials(ctx, target.ID, 0, 0)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for _, c := range store.LoginCredentials(creds) {
		ok, err := d.s.agentCanUseCredential(ctx, p, target, &c.ID, auth.ActionUse)
		if err != nil {
			return nil, err
		}
		if ok {
			ids = append(ids, c.ID)
		}
	}
	return ids, nil
}

// Exec runs one of this door's tools for the agent. approvedBy is the person
// who approved this call in the agent broker, "" when nobody did: an approved
// call is what stands in for an access request or a typed reason, as for a
// call this server's broker parked and a person approved.
func (d *AgentDoor) Exec(ctx context.Context, tool, agent, approvedBy string, args map[string]any) (map[string]any, bool, error) {
	t, ok := d.tools[tool]
	if !ok {
		return nil, false, fmt.Errorf("this server has no agent tool %q", tool)
	}
	// The same question again, so that nothing reaches a target between the
	// agent broker asking and the tool running that a grant does not cover.
	name, _ := args["target"].(string)
	if ok, err := d.Reaches(ctx, agent, name); err != nil {
		return nil, false, err
	} else if !ok {
		return nil, false, fmt.Errorf("agent not authorized for target %q", name)
	}
	// And a person's stop of the target for agents (PAMv2's Phase 10, finding
	// DK): the agent broker reads it before it calls this door, and a stop
	// placed in between must hold for this call too. A stopped target answers
	// as one the agent may not reach.
	if t, err := d.s.findTarget(ctx, name); err != nil {
		return nil, false, err
	} else if t == nil || t.DisabledAt != nil {
		return nil, false, fmt.Errorf("agent not authorized for target %q", name)
	}
	p := agentPrincipal(agent)
	ctx = withPrincipal(ctx, p)
	if approvedBy != "" {
		ctx = withApprovedByAPerson(ctx)
	}
	res, err := t.Execute(ctx, p, args)
	if err != nil {
		return nil, false, err
	}
	return res.Data, res.Sensitive, nil
}
