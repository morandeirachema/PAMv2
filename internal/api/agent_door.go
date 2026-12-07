package api

import (
	"context"
	"fmt"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/broker"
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
	tools map[string]broker.Tool
}

// AgentDoor is the door for the agent broker that runs in this process.
func (s *Server) AgentDoor() *AgentDoor {
	return &AgentDoor{s: s, tools: map[string]broker.Tool{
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
// Only a grant reaches: one that names the agent, or the agent role. A
// target with no grant at all is open to anyone this server lets connect
// unless PAM_REQUIRE_TARGET_GRANT says otherwise, and was to this server's
// own agents; through the agent broker it is not, whatever that setting
// says, because there no grant means invisible and unreachable.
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
	p := agentPrincipal(agent)
	ctx = withPrincipal(ctx, p)
	if approvedBy != "" {
		ctx = broker.WithApproved(ctx)
	}
	res, err := t.Execute(ctx, p, broker.Args(args))
	if err != nil {
		return nil, false, err
	}
	return res.Data, res.Sensitive, nil
}
