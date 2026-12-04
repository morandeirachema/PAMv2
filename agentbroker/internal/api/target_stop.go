package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 46 — a stop for one target. The kill switch stops everything and a
// kill stops one agent; until now, taking one target away from every agent
// meant deleting it, and with it its credentials, its grants and its pinned
// tools. Disabling keeps all of that and makes the target absent: for every
// tool, every listing and every delegation it answers exactly as a target
// the agent holds no grant on. Enabling puts it back as it was.
//
// It is an incident action, so like the other two stops it sits behind the
// approve capability (approvers and administrators, never an auditor) and
// demands a reason. The state is three columns of the target's row, read
// from the store by every call that resolves the target, so a stop thrown on
// one replica holds on all of them at their next call, with no cache to
// expire.
//
// A call the stop refused is the operator's doing, not the agent's. The
// agent is told what an agent without the target is told; the record says
// `broker.tool_call.stopped` and names the target, and the refusal counts
// against nobody's risk (broker.Stopped).

func (s *Server) targetStopRoutes() {
	s.mux.Handle("POST /api/targets/{id}/disable", s.authz(auth.CapApprove, s.switchTarget(true)))
	s.mux.Handle("POST /api/targets/{id}/enable", s.authz(auth.CapApprove, s.switchTarget(false)))
}

// targetStopReason is what the record says of a call a disabled target
// stopped: the target and the reason the human gave.
func targetStopReason(t *store.Target) string {
	return "target " + t.Name + " is disabled: " + t.DisabledReason
}

// targetStopped is the refusal of a call that reached a disabled target: err
// for the agent (the refusal it would get without the stop), the stop for the
// record.
func targetStopped(err error, t *store.Target) error {
	return broker.Stopped(err, targetStopReason(t))
}

// switchTarget disables or enables one target. The store's update is
// conditional on the state it leaves, so two humans at once cannot both
// disable; the trail row follows it, and if the trail is down the state is
// put back and the human gets 503, as for the kill switch: a stop nobody can
// later account for is as bad as one that silently failed.
func (s *Server) switchTarget(disable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
		if disable && reason == "" {
			writeError(w, http.StatusBadRequest, "reason is required to disable a target")
			return
		}
		if len([]rune(reason)) > maxStopReasonRunes {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("reason is at most %d characters", maxStopReasonRunes))
			return
		}
		prev, err := s.store.GetTarget(r.Context(), id)
		if err != nil {
			writeError(w, storeStatus(err), "target not found")
			return
		}
		// The store's update is the claim; this is the legible refusal for the
		// ordinary case, and it keeps prev true to the stop an enable ends.
		if prev.Disabled() == disable {
			if disable {
				writeError(w, http.StatusConflict, "target is already disabled")
			} else {
				writeError(w, http.StatusConflict, "target is not disabled")
			}
			return
		}
		p := principalFrom(r.Context())
		now := time.Now().UTC()
		if disable {
			err = s.store.DisableTarget(r.Context(), id, now, p.Name, reason)
		} else {
			err = s.store.EnableTarget(r.Context(), id)
		}
		switch {
		case errors.Is(err, store.ErrConflict) && disable:
			writeError(w, http.StatusConflict, "target is already disabled")
			return
		case errors.Is(err, store.ErrConflict):
			writeError(w, http.StatusConflict, "target is not disabled")
			return
		case err != nil:
			writeError(w, storeStatus(err), "store error; the target was not changed")
			return
		}
		action, verb := store.ActionTargetDisabled, "disabled"
		detail := fmt.Sprintf("target:%s kind:%s id:%d reason:%s", prev.Name, prev.Kind, id, broker.Field(reason, 160))
		if !disable {
			action, verb = store.ActionTargetEnabled, "enabled"
			// The row that ends a stop says which stop it ends.
			detail += fmt.Sprintf(" disabled_by:%s disabled_at:%s", broker.Field(prev.DisabledBy, 64), prev.DisabledAt.UTC().Format(time.RFC3339))
		}
		if err := s.mustAudit(r.Context(), p.Name, action, detail); err != nil {
			if rerr := s.undoTargetSwitch(r.Context(), prev); rerr != nil {
				// Not "not changed" when it was (gap G62).
				s.log.Error("target stop: trail down and state could not be put back", "target", prev.Name, "err", rerr)
				writeError(w, http.StatusServiceUnavailable, fmt.Sprintf("audit unavailable, and the previous state could not be put back: target %s may now be %s with no record of it; check GET /api/targets/%d", prev.Name, verb, id))
				return
			}
			writeError(w, http.StatusServiceUnavailable, "audit unavailable; the target was not changed")
			return
		}
		s.alert(r.Context(), action, p.Name, fmt.Sprintf("target %s %s by %s: %s", prev.Name, verb, p.Name, reason))
		t, err := s.store.GetTarget(r.Context(), id)
		if err != nil {
			writeError(w, storeStatus(err), "store error; the target was changed")
			return
		}
		writeJSON(w, http.StatusOK, t)
	}
}

// maxStopReasonRunes bounds the reason kept on the target's row.
const maxStopReasonRunes = 256

// undoTargetSwitch puts a target back in the state prev shows, after a switch
// the trail could not record.
func (s *Server) undoTargetSwitch(ctx context.Context, prev *store.Target) error {
	if prev.Disabled() {
		return s.store.DisableTarget(ctx, prev.ID, *prev.DisabledAt, prev.DisabledBy, prev.DisabledReason)
	}
	return s.store.EnableTarget(ctx, prev.ID)
}

// disabledTargets is the ids of the targets a human has disabled.
func (s *Server) disabledTargets(ctx context.Context) (map[int64]bool, error) {
	all, err := s.store.ListTargets(ctx)
	if err != nil {
		return nil, err
	}
	out := map[int64]bool{}
	for i := range all {
		if all[i].Disabled() {
			out[all[i].ID] = true
		}
	}
	return out, nil
}
