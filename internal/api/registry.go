package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/morandeirachema/pamvmcp/internal/auth"
	"github.com/morandeirachema/pamvmcp/internal/broker"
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
	s.mux.Handle("POST /api/agents/{id}/retire", s.authz(auth.CapManageAgents, s.retireAgent))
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
	s.audit(r.Context(), p.Name, "agent.updated", fmt.Sprintf("agent:%s id:%d kind:%s environment:%s purpose:%s", k.Name, id, orDash(in.Kind), orDash(in.Environment), broker.Field(in.Purpose, 64)))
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
	if err := s.mustAudit(r.Context(), p.Name, "agent.owner_changed", fmt.Sprintf("agent:%s id:%d from:%s to:%s", k.Name, id, k.Owner, owner.Username)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the owner was changed but not recorded — record it again")
		return
	}
	k.Owner = owner.Username
	writeJSON(w, http.StatusOK, k)
}

// retireAgent decommissions an agent: terminal, replica-wide, and in one
// transaction with the grants. Its parked calls are withdrawn so no human can
// approve work for an agent that no longer exists; the agent collects
// `failed: agent retired` if it ever asks.
func (s *Server) retireAgent(w http.ResponseWriter, r *http.Request) {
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
	parked := 0
	if s.opts.Broker != nil {
		parked = s.opts.Broker.WithdrawAllOf(r.Context(), k.Name, "agent retired")
	}
	now := time.Now().UTC()
	grants, err := s.store.RetireAgentKey(r.Context(), id, now)
	if err != nil {
		writeError(w, storeStatus(err), s.storeErrorMessage(err, "cannot retire agent"))
		return
	}
	p := principalFrom(r.Context())
	if err := s.mustAudit(r.Context(), p.Name, "agent.retired", fmt.Sprintf("agent:%s id:%d owner:%s grants:%d parked:%d", k.Name, id, k.Owner, grants, parked)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the agent was retired but not recorded — record it again")
		return
	}
	s.alert(r.Context(), "agent.retired", p.Name, fmt.Sprintf("agent %s retired by %s: %d grants removed, %d parked calls withdrawn", k.Name, p.Name, grants, parked))
	k.RetiredAt, k.Disabled, k.TokenHash = &now, true, ""
	writeJSON(w, http.StatusOK, map[string]any{"agent": k, "grants_removed": grants, "parked_withdrawn": parked})
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
