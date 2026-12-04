package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// The agent registry (Phase 19): what an agent is for, which client family
// runs it, where it lives, who is accountable for it, and the one terminal
// lifecycle step. Mirrors what the vendor platforms call agent context and
// ownership, lifecycle management and decommissioning.

// maxPurposeRunes bounds the free-text purpose; it is shown in listings and
// written into audit details, so it stays short.
const maxPurposeRunes = 256

// registryRoutes registers the agent registry on the administration surface.
func (s *Server) registryRoutes() {
	s.mux.Handle("PATCH /api/agents/{id}", s.authz(auth.CapManageAgents, s.updateAgentContext))
	s.mux.Handle("POST /api/agents/{id}/owner", s.authz(auth.CapManageAgents, s.transferAgentOwner))
	s.mux.Handle("POST /api/agents/{id}/retire", s.authz(auth.CapManageAgents, s.retireAgentHandler))
	// Phase 65: bind an agent to a proof key, or make it a bearer again.
	s.mux.Handle("POST /api/agents/{id}/dpop", s.authz(auth.CapManageAgents, s.setAgentDPoP))
}

// agentContext is the registry's free-form slice of an agent, validated once
// for create and update alike.
type agentContext struct {
	Purpose     string `json:"purpose"`
	Kind        string `json:"kind"`
	Environment string `json:"environment"`
}

// validate trims and checks the context: the purpose is bounded, kind and
// environment are name-shaped (they are policy values, so no spaces, no case).
func (c *agentContext) validate() error {
	c.Purpose, c.Kind, c.Environment = strings.TrimSpace(c.Purpose), strings.TrimSpace(c.Kind), strings.TrimSpace(c.Environment)
	if utf8.RuneCountInString(c.Purpose) > maxPurposeRunes {
		return fmt.Errorf("purpose must be at most %d characters", maxPurposeRunes)
	}
	if c.Kind != "" && !nameRE.MatchString(c.Kind) {
		return fmt.Errorf("kind must match ^[a-z0-9][a-z0-9-]{0,62}$ (e.g. claude-code, cursor, custom)")
	}
	if c.Environment != "" && !nameRE.MatchString(c.Environment) {
		return fmt.Errorf("environment must match ^[a-z0-9][a-z0-9-]{0,62}$ (e.g. prod, staging)")
	}
	return nil
}

func (s *Server) updateAgentContext(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var in agentContext
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := in.validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	k, err := s.store.GetAgentKey(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "agent not found")
		return
	}
	if k.RetiredAt != nil {
		writeError(w, http.StatusConflict, "agent is retired")
		return
	}
	if err := s.store.UpdateAgentKeyContext(r.Context(), id, in.Purpose, in.Kind, in.Environment); err != nil {
		writeError(w, storeStatus(err), "store error")
		return
	}
	p := principalFrom(r.Context())
	s.audit(r.Context(), p.Name, store.ActionAgentUpdated, fmt.Sprintf("agent:%s id:%d kind:%s environment:%s purpose:%s", k.Name, id, orDash(in.Kind), orDash(in.Environment), broker.Field(in.Purpose, 64)))
	k.Purpose, k.Kind, k.Environment = in.Purpose, in.Kind, in.Environment
	writeJSON(w, http.StatusOK, k)
}

// transferAgentOwner moves accountability to another existing human. Four-eyes
// follows: the new owner may no longer approve this agent's calls, the old one
// may. The trail names both.
func (s *Server) transferAgentOwner(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var in struct {
		Owner string `json:"owner"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(in.Owner) == "" {
		writeError(w, http.StatusBadRequest, "owner (an existing user) is required")
		return
	}
	k, err := s.store.GetAgentKey(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "agent not found")
		return
	}
	if k.RetiredAt != nil {
		writeError(w, http.StatusConflict, "agent is retired")
		return
	}
	owner, err := s.store.GetUserByName(r.Context(), strings.TrimSpace(in.Owner))
	if err != nil {
		writeError(w, http.StatusBadRequest, "owner must be an existing user")
		return
	}
	if strings.EqualFold(owner.Username, k.Owner) {
		writeError(w, http.StatusConflict, "already the owner")
		return
	}
	// Stored canonical (G34), like createAgent: policy compares exactly.
	if err := s.store.SetAgentKeyOwner(r.Context(), id, owner.Username); err != nil {
		writeError(w, storeStatus(err), "store error")
		return
	}
	p := principalFrom(r.Context())
	if err := s.mustAudit(r.Context(), p.Name, store.ActionAgentOwnerChanged, fmt.Sprintf("agent:%s id:%d from:%s to:%s", k.Name, id, k.Owner, owner.Username)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the owner was changed but not recorded — record it again")
		return
	}
	k.Owner = owner.Username
	writeJSON(w, http.StatusOK, k)
}

// errAuditUnavailable is returned by retireAgent when the retirement happened
// but the trail could not record it; the caller answers 503 and says so.
var errAuditUnavailable = errors.New("audit unavailable")

// retireAgentHandler decommissions an agent on request.
func (s *Server) retireAgentHandler(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	k, err := s.store.GetAgentKey(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "agent not found")
		return
	}
	if k.RetiredAt != nil {
		writeError(w, http.StatusConflict, "agent is already retired")
		return
	}
	grants, parked, err := s.retireAgent(r.Context(), k, principalFrom(r.Context()).Name)
	switch {
	case errors.Is(err, errAuditUnavailable):
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the agent was retired but not recorded — record it again")
		return
	case err != nil:
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot retire agent"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent": k, "grants_removed": grants, "parked_withdrawn": parked})
}

// retireAgent decommissions an agent: terminal, replica-wide, and in one
// transaction with the grants. Its parked calls are withdrawn so no human can
// approve work for an agent that no longer exists; the agent collects
// `failed: agent retired` if it ever asks. The one path for the registry's
// retire and for an access review's revoke (Phase 25), so both leave the same
// row. k is updated in place to its retired state on success.
func (s *Server) retireAgent(ctx context.Context, k *store.AgentKey, actor string) (grants, parked int, err error) {
	// Retire first, withdraw after (gap G45): a retirement that fails (a
	// concurrent retire, a store error) must cancel nothing, and once the key
	// is retired it cannot park a call the withdrawal would miss.
	now := time.Now().UTC()
	grants, err = s.store.RetireAgentKey(ctx, k.ID, now)
	if err != nil {
		return 0, 0, err
	}
	k.RetiredAt, k.Disabled, k.TokenHash = &now, true, ""
	if s.opts.Broker != nil {
		parked = s.opts.Broker.WithdrawAllOf(ctx, k.Name, "agent retired")
	}
	delegations := s.revokeDelegationsOf(ctx, k.Name, actor) // Phase 31
	if err := s.mustAudit(ctx, actor, store.ActionAgentRetired, fmt.Sprintf("agent:%s id:%d owner:%s grants:%d parked:%d delegations:%d", k.Name, k.ID, k.Owner, grants, parked, delegations)); err != nil {
		return grants, parked, fmt.Errorf("%w: %v", errAuditUnavailable, err)
	}
	s.alert(ctx, store.ActionAgentRetired, actor, fmt.Sprintf("agent %s retired by %s: %d grants removed, %d parked calls withdrawn", k.Name, actor, grants, parked))
	return grants, parked, nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
