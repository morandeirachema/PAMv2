package api

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 59 — the lifecycle of an unused agent, as Entra's is: past one
// threshold it is recorded idle and alerted, once; past a second it is
// disabled. An agent's idleness runs from its last use, or from its creation
// when it was never used. Each stretch of idleness acts once: a setting per
// agent holds the last action taken for it and the use it counts from, and is
// written compare-and-swap, so of the replicas that sweep, one acts. A human
// who enables an agent disabled for idleness is not overruled: the stretch was
// acted on, and only a new use starts another.

// idleKey is where an agent's last idleness action is kept.
func idleKey(id int64) string { return "agent.idle." + strconv.FormatInt(id, 10) }

// IdleSweep is the outcome of one sweep.
type IdleSweep struct{ Noticed, Disabled int }

// SweepIdleAgents applies the thresholds at now; either is off at 0. main's
// minute ticker calls it.
func SweepIdleAgents(ctx context.Context, st store.Store, notifier alert.Notifier, notice, disable time.Duration, now time.Time) (IdleSweep, error) {
	var out IdleSweep
	if notice <= 0 && disable <= 0 {
		return out, nil
	}
	keys, err := st.ListAgentKeys(ctx)
	if err != nil {
		return out, err
	}
	for i := range keys {
		k := &keys[i]
		if !k.Active(now) {
			continue // disabled, expired or retired: nothing left to stop
		}
		last := k.CreatedAt
		if k.LastUsedAt != nil && k.LastUsedAt.After(last) {
			last = *k.LastUsedAt
		}
		idle := now.Sub(last)
		var action string
		switch {
		case disable > 0 && idle >= disable:
			action = "disable"
		case notice > 0 && idle >= notice:
			action = "notice"
		default:
			continue
		}
		stamp := action + " " + last.UTC().Format(time.RFC3339Nano)
		cur, err := st.GetSetting(ctx, idleKey(k.ID))
		switch {
		case err == nil && cur == stamp:
			continue // this stretch was acted on already
		case errors.Is(err, store.ErrNotFound):
			cur = ""
		case err != nil:
			return out, err
		}
		if err := st.SwapSetting(ctx, idleKey(k.ID), cur, stamp); err != nil {
			if errors.Is(err, store.ErrConflict) {
				continue // another replica took it
			}
			return out, err
		}
		days := int(idle.Hours() / 24)
		detail := fmt.Sprintf("agent:%s id:%d owner:%s idle_days:%d last_used:%s", k.Name, k.ID, k.Owner, days, last.UTC().Format(time.RFC3339))
		if action == "disable" {
			if err := st.SetAgentKeyDisabled(ctx, k.ID, true); err != nil {
				return out, err
			}
			_ = st.AppendAudit(ctx, &store.AuditEvent{Actor: "system", Action: "agent.disable", Detail: detail + " reason:idle"})
			notify(ctx, notifier, "agent.disable", k.Name, fmt.Sprintf("agent %s (owner %s) disabled: unused for %d days", k.Name, k.Owner, days))
			out.Disabled++
			continue
		}
		if disable > 0 {
			detail += fmt.Sprintf(" disable_in_days:%d", int((disable-idle).Hours()/24))
		}
		_ = st.AppendAudit(ctx, &store.AuditEvent{Actor: "system", Action: store.ActionAgentIdle, Detail: detail})
		notify(ctx, notifier, store.ActionAgentIdle, k.Name, fmt.Sprintf("agent %s (owner %s) unused for %d days", k.Name, k.Owner, days))
		out.Noticed++
	}
	return out, nil
}

func notify(ctx context.Context, n alert.Notifier, typ, actor, detail string) {
	if n != nil {
		n.Notify(ctx, alert.Event{Type: typ, Actor: actor, Detail: detail, Time: time.Now().UTC()})
	}
}
