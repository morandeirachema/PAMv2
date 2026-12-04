package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// The kill switch (Phase 22): one cluster-wide stop a human throws when an
// incident is under way, and one per-agent kill. Both are incident actions,
// so they sit behind the approve capability (approvers and administrators),
// never an auditor's. The global state is one row in the store, read by every
// replica, so a switch thrown anywhere holds everywhere within a second.

// settingKillSwitch is the settings row the global switch lives under.
const settingKillSwitch = "killswitch"

// killCacheTTL bounds how stale a replica's view of the switch may be. The
// broker asks on every call; one store read per second per replica is the
// price of a stop that needs no restart and no shared memory.
const killCacheTTL = time.Second

// killState is the stored and served shape of the switch.
type killState struct {
	Engaged bool       `json:"engaged"`
	Reason  string     `json:"reason,omitempty"`
	By      string     `json:"by,omitempty"`
	At      *time.Time `json:"at,omitempty"`
}

// killCache is the per-replica cache of the stored state.
type killCache struct {
	mu   sync.Mutex
	st   killState
	read time.Time
}

// killRoutes registers the kill switch on the administration surface.
func (s *Server) killRoutes() {
	s.mux.Handle("POST /api/agents/{id}/kill", s.authz(auth.CapApprove, s.killAgent))
	s.mux.Handle("POST /api/killswitch", s.authz(auth.CapApprove, s.setKillSwitch))
	s.mux.Handle("GET /api/killswitch", s.authz(auth.CapReadInventory, s.getKillSwitch))
}

// readKillState reads the stored switch; never set means released.
func (s *Server) readKillState(ctx context.Context) (killState, error) {
	raw, err := s.store.GetSetting(ctx, settingKillSwitch)
	if errors.Is(err, store.ErrNotFound) {
		return killState{}, nil
	}
	if err != nil {
		return killState{}, err
	}
	var st killState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return killState{}, fmt.Errorf("kill switch state unreadable: %w", err)
	}
	return st, nil
}

// killSwitchEngaged is the broker's getter. It serves the cached state while
// it is younger than killCacheTTL and reads the store otherwise. A store that
// cannot be read fails CLOSED: a stop button that stops working when the
// database hiccups is not a stop button, and the chain write every call needs
// would fail on the same hiccup anyway.
func (s *Server) killSwitchEngaged(ctx context.Context) (bool, string) {
	s.kill.mu.Lock()
	defer s.kill.mu.Unlock()
	now := time.Now()
	if !s.kill.read.IsZero() && now.Sub(s.kill.read) < killCacheTTL {
		return s.kill.st.Engaged, s.kill.st.Reason
	}
	st, err := s.readKillState(ctx)
	if err != nil {
		s.log.Error("kill switch state unreadable; refusing calls", "err", err)
		return true, "state unreadable"
	}
	s.kill.st, s.kill.read = st, now
	return st.Engaged, st.Reason
}

// forgetKillCache makes the next broker question read the store, so the
// replica that threw or released the switch sees it at once.
func (s *Server) forgetKillCache() {
	s.kill.mu.Lock()
	defer s.kill.mu.Unlock()
	s.kill.read = time.Time{}
}

// getKillSwitch answers the stored state (not the cache) for the console
// banner and for operators checking after an incident.
func (s *Server) getKillSwitch(w http.ResponseWriter, r *http.Request) {
	st, err := s.readKillState(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// setKillSwitch engages or releases the global stop. The new state is written
// first and the trail row second; if the trail is down the state is put back
// and the human gets 503, because a stop nobody can later account for is as
// bad as one that silently failed.
func (s *Server) setKillSwitch(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Engaged *bool  `json:"engaged"`
		Reason  string `json:"reason"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Engaged == nil {
		writeError(w, http.StatusBadRequest, "engaged (true or false) is required")
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if *in.Engaged && reason == "" {
		writeError(w, http.StatusBadRequest, "reason is required to engage the kill switch")
		return
	}
	prev, err := s.readKillState(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	if prev.Engaged == *in.Engaged {
		if prev.Engaged {
			writeError(w, http.StatusConflict, "kill switch is already engaged")
		} else {
			writeError(w, http.StatusConflict, "kill switch is not engaged")
		}
		return
	}
	p := principalFrom(r.Context())
	now := time.Now().UTC()
	next := killState{Engaged: *in.Engaged, Reason: reason, By: p.Name, At: &now}
	raw, _ := json.Marshal(next)
	if err := s.store.PutSetting(r.Context(), settingKillSwitch, string(raw)); err != nil {
		writeError(w, http.StatusInternalServerError, "store error; the kill switch was not changed")
		return
	}
	s.forgetKillCache()
	action, verb := store.ActionKillSwitchEngaged, "engaged"
	if !next.Engaged {
		action, verb = store.ActionKillSwitchReleased, "released"
	}
	if err := s.mustAudit(r.Context(), p.Name, action, "reason:"+broker.Field(reason, 160)); err != nil {
		prevRaw, _ := json.Marshal(prev)
		if rerr := s.store.PutSetting(r.Context(), settingKillSwitch, string(prevRaw)); rerr != nil {
			// The answer says what is true (gap G62): the switch may stand as
			// asked, with no row to account for it.
			s.log.Error("kill switch: trail down and state could not be put back", "err", rerr)
			s.forgetKillCache()
			writeError(w, http.StatusServiceUnavailable, "audit unavailable, and the previous state could not be put back: the kill switch may now be "+verb+" with no record of it; check GET /api/killswitch")
			return
		}
		s.forgetKillCache()
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the kill switch was not changed")
		return
	}
	s.alert(r.Context(), action, p.Name, fmt.Sprintf("kill switch %s by %s: %s", verb, p.Name, reason))
	writeJSON(w, http.StatusOK, next)
}

// killAgent stops one agent at once: its key is suspended (every replica
// refuses its next request), its parked calls are withdrawn so no human can
// approve work for it, and the agent collects `failed: killed` if it ever asks.
// Suspension is reversible by an administrator; retirement is not, and a
// retired agent cannot be killed because there is nothing left to stop.
func (s *Server) killAgent(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &in); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		writeError(w, http.StatusBadRequest, "reason is required")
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
	if err := s.store.SetAgentKeyDisabled(r.Context(), id, true); err != nil {
		writeError(w, storeStatus(err), "store error")
		return
	}
	parked := 0
	if s.opts.Broker != nil {
		parked = s.opts.Broker.WithdrawAllOf(r.Context(), k.Name, "killed")
	}
	p := principalFrom(r.Context())
	delegations := s.revokeDelegationsOf(r.Context(), k.Name, p.Name) // Phase 31
	if err := s.mustAudit(r.Context(), p.Name, store.ActionAgentKilled, fmt.Sprintf("agent:%s id:%d reason:%s parked:%d delegations:%d", k.Name, id, broker.Field(reason, 160), parked, delegations)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the agent was killed but not recorded — record it again")
		return
	}
	s.alert(r.Context(), store.ActionAgentKilled, p.Name, fmt.Sprintf("agent %s killed by %s: %s (%d parked calls withdrawn)", k.Name, p.Name, reason, parked))
	k.Disabled = true
	writeJSON(w, http.StatusOK, map[string]any{"agent": k, "parked_withdrawn": parked})
}
