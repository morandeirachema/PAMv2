package api

import (
	"context"
	"errors"
	"fmt"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 56 — scope challenges. An upstream reached through an OAuth login
// may answer that the token lacks a scope (403, insufficient_scope, the
// scopes it needs named in the challenge). MCP 2026-07-28 has a client acting
// for a user step up: ask the user again for what the login had and what the
// challenge names. PAMvMCP cannot ask: the human is not in the call. So the
// scopes are recorded on the login, the agent is told who must connect it
// again, and the next start of that login is a step-up that asks for both.

// challenged turns an upstream's insufficient_scope into the refusal the
// agent is given, recorded on the login that served the call; any other
// error passes through.
func (s *Server) challenged(ctx context.Context, p *auth.Principal, target *store.Target, red *redactor, err error) error {
	var se *mcp.ScopeError
	if !errors.As(err, &se) || red == nil || red.loginID == 0 {
		return err
	}
	return s.scopeChallenged(ctx, p.Name, target, red.loginID, se.Scope)
}

// scopeChallenged records the scopes on the login, audits and alerts, and
// says who must connect again. A challenge that names no scope is recorded in
// the trail only: a step-up would ask for nothing more.
func (s *Server) scopeChallenged(ctx context.Context, actor string, target *store.Target, credID int64, scope string) error {
	c, err := s.store.GetCredential(ctx, credID)
	if err != nil {
		return fmt.Errorf("the upstream %s refused the call for a scope its login lacks (%s)", target.Name, scope)
	}
	if want := unionScopes(c.ScopeChallenge, scope); want != c.ScopeChallenge && len(want) <= 512 {
		if err := s.store.SetScopeChallenge(ctx, credID, want); err != nil {
			s.log.Error("scope challenge not recorded", "cred", credID, "err", err)
		}
	}
	s.audit(ctx, actor, store.ActionOAuthScopeChallenged, fmt.Sprintf("target:%s cred:%d%s scope:%s", target.Name, credID, loginFor(c.ForUserIssuer, c.ForUser), broker.Field(scope, 200)))
	s.alert(ctx, store.ActionOAuthScopeChallenged, actor, fmt.Sprintf("upstream %s needs scope %q its login lacks", target.Name, scope))
	who := "an administrator must start the login on " + target.Name + " again"
	if c.ForUser != "" {
		who = fmt.Sprintf("the user connects it again from the agent broker's console (POST /api/me/logins {\"target\": %q})", target.Name)
	}
	if scope == "" {
		return fmt.Errorf("the upstream %s says the login lacks a scope and names none: %s, asking for the scope it needs", target.Name, who)
	}
	return fmt.Errorf("the upstream %s needs scope %q, which its login was not granted: %s, and the new login will ask for it", target.Name, scope, who)
}
