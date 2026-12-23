package api

import (
	"context"
	"slices"

	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// ServerDoor is the server's own door for an agent onto the inventory
// (PAMv2's Phase 5), given when pam-server runs this program in its process,
// where the inventory is one: this program's targets, credentials and grants
// are the server's rows (inventory.Over), under the server's controls. The
// server decides who reaches a target and with which credential; this
// program's policy, approvals and chain wrap each call. The types are plain
// so that neither program imports the other's API.
type ServerDoor interface {
	// Reaches reports whether the agent may reach the target named name: a
	// grant to it or to the role agent, its safe, label rules. A target it may
	// not reach is not told apart from none.
	Reaches(ctx context.Context, agent, name string) (bool, error)
	// AdmitIDs applies to the agent and the target every gate the server
	// puts on a target or a credential (protocol policy, an access request or
	// a reason that approvedBy, a person who approved this call, stands in
	// for, credential scopes, vendor contracts) and answers the ids of the
	// credentials there the agent may use. A one-time access request is spent.
	AdmitIDs(ctx context.Context, agent, name, approvedBy string) ([]int64, error)
	// UsableIDs answers the ids of the credentials on the target the agent's
	// grants cover, and nothing more: for list_credentials, which opens none
	// and spends no access request.
	UsableIDs(ctx context.Context, agent, name string) ([]int64, error)
	// Reach answers, for each of the agents, every target the server's grants
	// let it reach and why (a grant to it or to the role agent, its safe, a
	// label rule), with the credentials the grants are scoped to: Reaches for
	// the whole estate, read once for all of them (PAMv2's Phase 36). It is
	// what the grants admit; it spends nothing and opens nothing.
	Reach(ctx context.Context, agents []string) (map[string][]auth.Reach, error)
	// Exec runs the server's agent tool of that name (ssh_exec, winrm_exec)
	// for the agent, through every gate the server applies to it, with its
	// supervision and recording. approvedBy is as for AdmitIDs.
	Exec(ctx context.Context, tool, agent, approvedBy string, args map[string]any) (data map[string]any, sensitive bool, err error)
}

// viaServer runs ssh_exec and winrm_exec through the server's door in
// pam-server (PAMv2's Phase 5): this program's own rules first (grantedTarget:
// the server's reach for every agent the authority passed through, a target a
// person stopped), then the server's tool, with its gates, supervision and
// recording. It answers handled false without a server door, which since
// PAMv2's Phase 7 only this package's own tests build: the call is served here.
func (s *Server) viaServer(ctx context.Context, tool string, p *auth.Principal, args broker.Args) (broker.Result, bool, error) {
	door := s.opts.ServerDoor
	if door == nil {
		return broker.Result{}, false, nil
	}
	name, _ := args["target"].(string)
	if _, err := s.grantedTarget(ctx, p.Name, name); err != nil {
		return broker.Result{}, true, err
	}
	data, sensitive, err := door.Exec(ctx, tool, p.Name, broker.ApprovedBy(ctx), map[string]any(args))
	if err != nil {
		return broker.Result{}, true, err
	}
	return broker.Result{Data: data, Sensitive: sensitive}, true, nil
}

// usableCredentials is the target's credentials a tool may open for the
// agent: in pam-server, those the server's door admits by its gates (PAMv2's
// Phase 5); without a door (this package's own tests), every one.
func (s *Server) usableCredentials(ctx context.Context, agent string, t *store.Target) ([]store.Credential, error) {
	creds, err := s.store.ListCredentials(ctx, t.ID)
	if err != nil || s.opts.ServerDoor == nil {
		return creds, err
	}
	ids, err := s.opts.ServerDoor.AdmitIDs(ctx, agent, t.Name, broker.ApprovedBy(ctx))
	if err != nil {
		return nil, err
	}
	admitted := make([]store.Credential, 0, len(creds))
	for _, c := range creds {
		if slices.Contains(ids, c.ID) {
			admitted = append(admitted, c)
		}
	}
	return admitted, nil
}

// callerCredentials is usableCredentials for the caller of ctx: an agent's
// call (broker.IdentityOf) has the server's door admit them in pam-server; a
// person's, an administrator pinning an upstream's tools, opens what the
// target holds, as an administration of the target.
func (s *Server) callerCredentials(ctx context.Context, t *store.Target) ([]store.Credential, error) {
	if id := broker.IdentityOf(ctx); id != nil && id.AgentName != "" {
		return s.usableCredentials(ctx, id.AgentName, t)
	}
	return s.store.ListCredentials(ctx, t.ID)
}

// listableCredentials is the target's credentials list_credentials names for
// the agent: in pam-server, those the server's grants cover for it
// (UsableIDs), so a grant scoped to one credential does not name the others;
// without a door (this package's own tests), every one.
func (s *Server) listableCredentials(ctx context.Context, agent string, t *store.Target) ([]store.Credential, error) {
	creds, err := s.store.ListCredentials(ctx, t.ID)
	if err != nil || s.opts.ServerDoor == nil {
		return creds, err
	}
	ids, err := s.opts.ServerDoor.UsableIDs(ctx, agent, t.Name)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(creds, func(c store.Credential) bool { return !slices.Contains(ids, c.ID) }), nil
}
