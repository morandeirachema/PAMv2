package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/risk"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 24 — risk signals. The score is read from the record (risk.Score), so
// an operator can always see it; turning it into a suspension is the
// operator's choice (PAM_RISK_SUSPEND_AT). The check runs where a signal is
// written — after a denied or failed outcome, a rate or budget refusal, a
// redaction — never on an executed call and never for a human.

// ActionAgentSuspended is the trail row an automatic suspension writes, under
// actor `system`: nobody clicked, the record did.
const ActionAgentSuspended = store.ActionAgentSuspended

func (s *Server) riskRoutes(m *http.ServeMux) {
	m.Handle("GET /api/risk", s.authz(auth.CapReadAudit, s.listRisk))
	m.Handle("GET /api/agents/{id}/risk", s.authz(auth.CapReadAudit, s.agentRisk))
}

// riskWindow is the rolling window the score covers (24h unless configured).
func (s *Server) riskWindow() time.Duration {
	if s.opts.RiskWindow <= 0 {
		return 24 * time.Hour
	}
	return s.opts.RiskWindow
}

// riskReport scores one agent over the configured window.
func (s *Server) riskReport(ctx context.Context, agent string) (risk.Report, error) {
	since, err := s.riskSince(ctx, agent)
	if err != nil {
		return risk.Report{}, err
	}
	return risk.Score(ctx, s.store, agent, since)
}

// riskFloorKey names the setting that holds when an administrator last
// enabled the agent (gap G47). Every replica reads the same row.
func riskFloorKey(agent string) string { return "risk_floor." + agent }

// riskSince is where an agent's window starts: the rolling window, or the
// moment an administrator last enabled it if that is later, so a re-enabled
// agent is judged on what it does next, not suspended again by the signals
// that suspended it (gap G47). A garbled floor forgives nothing.
func (s *Server) riskSince(ctx context.Context, agent string) (time.Time, error) {
	since := time.Now().Add(-s.riskWindow())
	raw, err := s.store.GetSetting(ctx, riskFloorKey(agent))
	if errors.Is(err, store.ErrNotFound) {
		return since, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	if floor, perr := time.Parse(time.RFC3339Nano, raw); perr == nil && floor.After(since) {
		return floor, nil
	}
	return since, nil
}

// riskReports scores every agent, highest score first, then by name. One
// report is a handful of counts, so the cost is bounded by the registry.
func (s *Server) riskReports(ctx context.Context) ([]risk.Report, error) {
	keys, err := s.store.ListAgentKeys(ctx)
	if err != nil {
		return nil, err
	}
	reps := make([]risk.Report, 0, len(keys))
	for _, k := range keys {
		rep, err := s.riskReport(ctx, k.Name)
		if err != nil {
			return nil, fmt.Errorf("risk score for %s: %w", k.Name, err)
		}
		reps = append(reps, rep)
	}
	sort.SliceStable(reps, func(i, j int) bool {
		if reps[i].Score != reps[j].Score {
			return reps[i].Score > reps[j].Score
		}
		return reps[i].Agent < reps[j].Agent
	})
	return reps, nil
}

// listRisk reports every agent; the REST face of riskReports.
func (s *Server) listRisk(w http.ResponseWriter, r *http.Request) {
	reps, err := s.riskReports(r.Context())
	if err != nil {
		s.log.Error("risk score failed", "err", err)
		writeError(w, http.StatusServiceUnavailable, "audit log unavailable; no score")
		return
	}
	writeJSON(w, http.StatusOK, reps)
}

// agentRisk reports one agent: the score and the signals behind it.
func (s *Server) agentRisk(w http.ResponseWriter, r *http.Request) {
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
	rep, err := s.riskReport(r.Context(), k.Name)
	if err != nil {
		s.log.Error("risk score failed", "agent", k.Name, "err", err)
		writeError(w, http.StatusServiceUnavailable, "audit log unavailable; no score")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// riskAfter is the dispatcher's hook: only a non-executed outcome is a signal.
func (s *Server) riskAfter(ctx context.Context, agent string, status broker.Status) {
	if status == broker.StatusDenied || status == broker.StatusFailed {
		s.riskCheck(ctx, agent)
	}
}

// riskCheck suspends the agent when its score has reached the operator's
// threshold: disabled (reversible by enable), parked calls withdrawn, the trail
// told under `system`, the operator alerted. A score that cannot be read decides
// nothing and says so in the log; a suspension the trail cannot record still
// stands, because leaving a high-risk agent active to keep the record tidy
// would be the wrong trade.
func (s *Server) riskCheck(ctx context.Context, agent string) {
	if s.opts.RiskSuspendAt <= 0 {
		return
	}
	rep, err := s.riskReport(ctx, agent)
	if err != nil {
		s.log.Error("risk score unavailable; no suspension decided", "agent", agent, "err", err)
		return
	}
	if rep.Score < s.opts.RiskSuspendAt {
		return
	}
	k, err := s.store.GetAgentKeyByName(ctx, agent)
	if err != nil || !k.Active(time.Now()) {
		return // already suspended, retired or gone: nothing to do twice
	}
	if err := s.store.SetAgentKeyDisabled(ctx, k.ID, true); err != nil {
		s.log.Error("risk suspension failed", "agent", agent, "score", rep.Score, "err", err)
		return
	}
	parked := 0
	if s.opts.Broker != nil {
		parked = s.opts.Broker.WithdrawAllOf(ctx, agent, "suspended: risk")
	}
	delegations := s.revokeDelegationsOf(ctx, agent, "system") // Phase 31
	detail := fmt.Sprintf("agent:%s id:%d owner:%s reason:risk score:%d level:%s threshold:%d parked:%d delegations:%d", k.Name, k.ID, k.Owner, rep.Score, rep.Level, s.opts.RiskSuspendAt, parked, delegations)
	if err := s.mustAudit(ctx, "system", ActionAgentSuspended, detail); err != nil {
		s.log.Error("agent suspended for risk but the trail is down; the suspension stands", "agent", agent, "score", rep.Score, "err", err)
	}
	s.alert(ctx, ActionAgentSuspended, agent, fmt.Sprintf("agent %s (owner %s) suspended: risk score %d (%s) reached %d; %d parked call(s) withdrawn", k.Name, k.Owner, rep.Score, rep.Level, s.opts.RiskSuspendAt, parked))
}
