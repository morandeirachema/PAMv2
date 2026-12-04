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
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 57 — a stop for one run. The kill switch stops everything, a kill
// one agent, a target stop one target; none of them ends one conversation an
// agent is having while it goes wrong, which is what an incident usually
// wants. A stop for one run does:
//   - its calls are refused, before anything else is done, chained as an
//     operator's stop (no agent's risk, gap G41's rule);
//   - its parked calls are withdrawn, and its decided outcomes collect
//     nothing (its resume tokens are left unspent, as under the kill switch);
//   - the delegations minted in it are revoked, with everything below them.
//
// A session ends with the stop; the agent may open another, as it may after
// any session. A modern run (Phase 55) is its credential's: a token's run
// stays stopped for as long as the token lives, a static key's until it goes
// idle. The stop is a row read by every call, so it holds on every replica at
// once.

// ActionRunStopped is the primary-trail record of a stop for one run.
const ActionRunStopped = store.ActionRunStopped

func (s *Server) runStopRoutes() {
	// An incident action, as the other stops: approvers and administrators.
	s.mux.Handle("POST /api/runs/{session}/stop", s.authz(auth.CapApprove, s.stopRun))
}

// runStopped is the broker's view of the stop: a stop that cannot be read
// refuses the call (fail closed), as a kill switch that cannot be read does.
func (s *Server) runStopped(ctx context.Context, run string) (bool, string) {
	r, err := s.store.GetStoppedRun(ctx, run)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, ""
	case err != nil:
		s.log.Error("stopped-run state unreadable; refusing the call", "run", run, "err", err)
		return true, "the run's state could not be read; call refused"
	}
	return true, r.Reason
}

// stopRun is POST /api/runs/{session}/stop {reason}.
func (s *Server) stopRun(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	run := r.PathValue("session")
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len([]rune(in.Reason)) > 500 {
		writeError(w, http.StatusBadRequest, "a stop needs a reason of at most 500 characters")
		return
	}
	evs, err := s.store.ListChainBySession(ctx, run)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	if len(evs) == 0 {
		writeError(w, http.StatusNotFound, "no such run")
		return
	}
	reason := fmt.Sprintf("stopped by %s: %s", p.Name, in.Reason)
	if err := s.store.StopRun(ctx, &store.StoppedRun{RunID: run, StoppedBy: p.Name, Reason: reason}); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "the run is stopped already")
			return
		}
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	// A stop nobody can account for must not stand: audit, or take it back.
	detail := fmt.Sprintf("run:%s agent:%s by:%s reason:%s", broker.Field(run, 64), broker.Field(evs[0].Actor, 64), p.Name, broker.Field(in.Reason, 200))
	if err := s.mustAudit(ctx, p.Name, ActionRunStopped, detail); err != nil {
		_ = s.store.UnstopRun(ctx, run)
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the run was not stopped")
		return
	}
	// Then everything in flight in it, settled whatever the human's
	// connection does.
	sctx, done := broker.Settled(ctx)
	defer done()
	parked := s.opts.Broker.WithdrawWhere(sctx, func(pc *store.ParkedCall) bool { return pc.SessionID == run }, broker.RunStopReason+": "+reason)
	delegations := s.revokeDelegationsMintedIn(sctx, evs, p.Name)
	s.alert(sctx, ActionRunStopped, evs[0].Actor, fmt.Sprintf("run %s of agent %s stopped by %s: %s; %d parked call(s) withdrawn, %d delegation(s) revoked",
		broker.Field(run, 64), evs[0].Actor, p.Name, in.Reason, parked, delegations))
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "agent": evs[0].Actor, "stopped_by": p.Name, "reason": in.Reason, "parked_withdrawn": parked, "delegations_revoked": delegations})
}

// revokeDelegationsMintedIn revokes every live delegation a `delegate` call
// of the run minted, with every delegation below it, and withdraws the
// parked calls made under any of them. Returns how many were revoked.
func (s *Server) revokeDelegationsMintedIn(ctx context.Context, evs []store.ChainEvent, by string) int {
	var calls []string
	for _, ev := range evs {
		if ev.Action != broker.ActionToolCallExecuted {
			continue
		}
		if f := broker.ParseFields(ev.Detail); f["tool"] == "delegate" && f["call"] != "" {
			calls = append(calls, f["call"])
		}
	}
	if len(calls) == 0 {
		return 0
	}
	all, err := s.store.ListDelegations(ctx)
	if err != nil {
		s.log.Error("delegations minted in a stopped run not revoked", "err", err)
		return 0
	}
	now, n := time.Now().UTC(), 0
	var subjects []string
	for _, d := range all {
		if !slices.Contains(calls, d.CallID) {
			continue
		}
		for _, id := range append([]int64{d.ID}, descendants(all, d.ID)...) {
			subjects = append(subjects, agentid.DelegationSubjectPrefix+strconv.FormatInt(id, 10))
			if s.store.RevokeDelegation(ctx, id, by, now) == nil {
				n++
			}
		}
	}
	if len(subjects) > 0 {
		s.opts.Broker.WithdrawSubjects(ctx, subjects, "delegation revoked: the run that minted it was stopped")
	}
	return n
}

// stoppedRuns maps each stopped run to its stop, for the runs listing.
func (s *Server) stoppedRuns(ctx context.Context) map[string]store.StoppedRun {
	out := map[string]store.StoppedRun{}
	list, err := s.store.ListStoppedRuns(ctx)
	if err != nil {
		s.log.Error("stopped runs unreadable for the listing", "err", err)
		return out
	}
	for _, r := range list {
		out[r.RunID] = r
	}
	return out
}
