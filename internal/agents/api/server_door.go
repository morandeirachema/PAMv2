package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/morandeirachema/pamv2/internal/agents/auth"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// ServerDoor is the server's own door for an agent onto the server's
// inventory (PAMv2's Phase 5, step 3), given when pam-server runs this
// program in its process. The server already decides there every control it
// puts on a target and a credential, for the agents of its own broker; this
// program's policy, approvals and chain wrap each call it hands over. The
// types are plain so that neither program imports the other's API.
type ServerDoor interface {
	// Reaches reports whether the server holds a target named name that the
	// agent may reach; one it may not reach is not told apart from none.
	Reaches(ctx context.Context, agent, name string) (bool, error)
	// Targets lists the server's targets the agent may reach, for list_targets:
	// name, kind (ssh or winrm, the two its tools serve), host and port.
	Targets(ctx context.Context, agent string) ([]map[string]any, error)
	// Exec runs the server's agent tool of that name (ssh_exec, winrm_exec)
	// for the agent, through every gate the server applies to it. approvedBy
	// is the person who approved this call here, "" when nobody did.
	Exec(ctx context.Context, tool, agent, approvedBy string, args map[string]any) (data map[string]any, sensitive bool, err error)
}

// viaServer hands a call to the server's door when the target is the
// server's and not this program's (PAMv2's Phase 5). It answers handled
// false when the call is this program's own to serve, as it was before: no
// door, or a name the server does not hold for this agent. A name both
// inventories hold for it is refused, because which one is meant cannot be
// told. In a delegated call the server must admit every agent the authority
// passed through, as this program's own grants must (grantHolders).
func (s *Server) viaServer(ctx context.Context, tool string, p *auth.Principal, args broker.Args) (broker.Result, bool, error) {
	door := s.opts.ServerDoor
	if door == nil {
		return broker.Result{}, false, nil
	}
	name, _ := args["target"].(string)
	reached := true
	for _, holder := range grantHolders(ctx, p.Name) {
		ok, err := door.Reaches(ctx, holder, name)
		if err != nil {
			return broker.Result{}, true, fmt.Errorf("the server's inventory cannot be read: %w", err)
		}
		reached = reached && ok
	}
	if !reached {
		return broker.Result{}, false, nil
	}
	switch _, err := s.store.GetTargetByName(ctx, name); {
	case err == nil:
		return broker.Result{}, true, fmt.Errorf("target %q is in this program's inventory and in the server's: rename one of them", name)
	case !errors.Is(err, store.ErrNotFound):
		return broker.Result{}, true, err
	}
	data, sensitive, err := door.Exec(ctx, tool, p.Name, broker.ApprovedBy(ctx), map[string]any(args))
	if err != nil {
		return broker.Result{}, true, err
	}
	return broker.Result{Data: data, Sensitive: sensitive}, true, nil
}
