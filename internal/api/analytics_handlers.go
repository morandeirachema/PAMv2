package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/analytics"
	"github.com/morandeirachema/pamv2/internal/report"
)

// maxAnalyticsWindow caps how far back the risk endpoint will score, so a large
// ?window_min= can't make a single request load the entire audit history into
// memory (an authenticated-but-bounded resource-exhaustion guard).
const maxAnalyticsWindow = 7 * 24 * time.Hour

// analyticsAlert records the last risk alert raised for an actor: the score it
// fired at and when. It drives both the "only re-alert on a worsening trend"
// dedup and the cooldown that lets a sustained/recurring incident re-alert.
type analyticsAlert struct {
	score int
	at    time.Time
}

// analyticsRisk scores the recent audit window into per-actor behavioral risk
// findings and returns them, highest score first. An optional ?min_level=
// (medium|high|critical) filters the result, and ?window_min= overrides how far
// back to score. Read-only (CapReadAudit) — an auditor reviews risk without
// changing any access.
func (s *Server) analyticsRisk(w http.ResponseWriter, r *http.Request) {
	if s.analytics == nil {
		writeError(w, http.StatusNotFound, "threat analytics is not enabled")
		return
	}
	window := s.analyticsWindow
	if q := r.URL.Query().Get("window_min"); q != "" {
		if m, err := time.ParseDuration(q + "m"); err == nil && m > 0 {
			window = m
		}
	}
	if window > maxAnalyticsWindow {
		window = maxAnalyticsWindow
	}
	filter, ferr := parseFindingFilter(r.URL.Query())
	if ferr != nil {
		writeError(w, http.StatusBadRequest, ferr.Error())
		return
	}
	since := time.Now().Add(-window)
	events, reviewed, err := s.findings(r.Context(), since, r.URL.Query().Get("min_level"), filter)
	if err != nil {
		storeError(w, err)
		return
	}
	if r.URL.Query().Get("format") == "csv" {
		// An export leaves PAMv1 for whoever it is sent to, so it is on the
		// trail — the same report.view row the connections CSV writes.
		var buf strings.Builder
		rows, err := writeRiskCSV(&buf, reviewed)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "csv export failed")
			return
		}
		s.audit(r.Context(), "report.view", "report:risk format:csv window_min:"+strconv.Itoa(int(window.Minutes()))+
			" findings:"+strconv.Itoa(len(reviewed))+" rows:"+strconv.Itoa(rows))
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="pamv1-risk-findings.csv"`)
		_, _ = io.WriteString(w, buf.String())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"window_minutes": int(window.Minutes()),
		"since":          since,
		"scored_events":  events,
		"findings":       reviewed,
	})
}

// findings is the one engine's findings from since on, at or above
// minLevel, with their review standing, filtered (PAMv2's Phase 13): what GET
// /api/analytics/risk answers, and the administration MCP's findings tool.
func (s *Server) findings(ctx context.Context, since time.Time, minLevel string, filter findingFilter) (int, []reviewedFinding, error) {
	events, err := s.store.ExportAudit(ctx, since, time.Time{})
	if err != nil {
		return 0, nil, err
	}
	findings := s.analytics.Score(events)
	if minLevel != "" {
		want := analytics.LevelRank(minLevel)
		filtered := findings[:0:0]
		for _, f := range findings {
			if analytics.LevelRank(f.Level) >= want {
				filtered = append(filtered, f)
			}
		}
		findings = filtered
	}
	// Each finding carries the review standing for its actor, if any (Phase
	// 307). A review is an annotation: it was not consulted above, so it
	// filters nothing and changes no score.
	reviews, err := s.riskReviews(ctx, time.Now())
	if err != nil {
		return 0, nil, err
	}
	return len(events), filter.apply(withReviews(findings, reviews)), nil
}

// Insights is what the administration MCP reads of the server (PAMv2's Phase
// 13): the one engine's findings and who holds the most privilege, read-only.
// pam-server hands it to the agent broker it runs.
func (s *Server) Insights() *Insights { return &Insights{s: s} }

// Insights answers the administration MCP's two server tools.
type Insights struct{ s *Server }

// Findings is the findings over the analytics window, filtered as GET
// /api/analytics/risk filters them (q holds the same parameters).
func (in *Insights) Findings(ctx context.Context, q url.Values) (any, error) {
	if in.s.analytics == nil {
		return nil, errors.New("threat analytics is not enabled")
	}
	filter, err := parseFindingFilter(q)
	if err != nil {
		return nil, err
	}
	since := time.Now().Add(-in.s.analyticsWindow)
	scored, reviewed, err := in.s.findings(ctx, since, q.Get("min_level"), filter)
	if err != nil {
		return nil, errors.New("audit log unavailable")
	}
	// The standing SSH keys the latest scans found (PAMv2's Phase 28), as the
	// hygiene report lists them.
	_, _, keyFindings, err := in.s.sshKeyEstate(ctx)
	if err != nil {
		return nil, errors.New("store error")
	}
	// And the members found in a directory group PAMv2 manages that it did
	// not put there (PAMv2's Phase 33).
	recs, err := in.s.managedReconciles(ctx)
	if err != nil {
		return nil, errors.New("store error")
	}
	groupFindings := directoryGroupHygiene(recs)
	if groupFindings == nil {
		groupFindings = []report.HygieneFinding{}
	}
	return map[string]any{"since": since, "scored_events": scored, "findings": reviewed, "ssh_key_findings": keyFindings,
		"directory_group_findings": groupFindings}, nil
}

// Ranking is who holds the most privilege, people and agents, the top limit.
func (in *Insights) Ranking(ctx context.Context, limit int) (any, error) {
	if limit < 1 || limit > maxRankingLimit {
		limit = defaultRankingLimit
	}
	ranked, err := in.s.rankPrivilege(ctx)
	if err != nil {
		return nil, errors.New("store error")
	}
	total := len(ranked)
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	return map[string]any{"total": total, "subjects": ranked}, nil
}

// analyticsSignals is GET /api/analytics/signals (Phase 305): the catalog of
// every signal the engine can raise — its theme, the MITRE ATT&CK technique
// it is evidence of, the NIST 800-53 controls it supports, what it means and
// what to do about it. Reference data, the same for every caller and every
// deployment, so reading it is not audited.
func (s *Server) analyticsSignals(w http.ResponseWriter, r *http.Request) {
	// Filtered by theme, technique, tactic or NIST control (PAMv2's Phase 13).
	filter, err := parseSignalFilter(r.URL.Query())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	signals := analytics.Catalog()
	if !filter.empty() {
		kept := signals[:0:0]
		for _, info := range signals {
			if filter.matches(info) {
				kept = append(kept, info)
			}
		}
		signals = kept
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"attack_version": analytics.AttackVersion,
		"signals":        signals,
	})
}

// RunAnalyticsWorker runs the background threat-analytics scorer until ctx is
// cancelled: each tick it scores the recent audit window and, for any actor at
// high or critical risk it has not already alerted on at that score, appends an
// audit event, fires the alert channel, and — when auto-kill is on and the actor
// is critical — terminates their live sessions. Safe to call in a goroutine; a
// no-op when analytics or the interval is disabled.
func (s *Server) RunAnalyticsWorker(ctx context.Context, interval time.Duration) {
	if s.analytics == nil || interval <= 0 {
		return
	}
	s.log.Info("threat-analytics worker started",
		"interval", interval.String(), "window", s.analyticsWindow.String(), "auto_kill", s.analyticsAutoKill)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Run under a leader lock so N replicas don't each alert on and
			// auto-kill the same actor (duplicate alerts / redundant kills).
			ran, err := s.store.WithLeaderLock(ctx, analyticsLockKey, func(c context.Context) error {
				s.analyticsPass(c, time.Now())
				return nil
			})
			if err != nil {
				s.log.Warn("threat-analytics lock unavailable; skipping pass", "err", err)
			} else if !ran {
				s.log.Debug("threat-analytics pass skipped (another replica is leader)")
			}
		}
	}
}

// analyticsPass performs one scoring pass as of now, alerting on and optionally
// responding to newly elevated actors. now is passed explicitly so the pass is
// testable without wall-clock dependence.
func (s *Server) analyticsPass(ctx context.Context, now time.Time) {
	since := now.Add(-s.analyticsWindow)
	events, err := s.store.ExportAudit(ctx, since, now)
	if err != nil {
		s.log.Error("analytics: audit export failed", "err", err)
		return
	}
	// History for the novelty signal (Phase 86): what these actors were already
	// doing BEFORE the scored window. Read separately and deliberately — a nil
	// baseline scores exactly as before, so a failed read degrades the pass
	// rather than skipping it. Losing one signal is better than losing the run.
	var baseline *analytics.Baseline
	if s.analyticsBaseline > 0 {
		hist, herr := s.store.ExportAudit(ctx, since.Add(-s.analyticsBaseline), since)
		if herr != nil {
			s.log.Warn("analytics: baseline read failed; scoring without novelty", "err", herr)
		} else {
			baseline = analytics.BuildBaseline(hist)
		}
	}
	// Evict actors whose last alert has passed the cooldown. This bounds the map
	// (actor names from auth-failure events are attacker-controlled, so they must
	// not accumulate forever) and lets a sustained or recurring incident re-alert
	// and, if critical, be re-killed rather than being suppressed permanently.
	s.analyticsMu.Lock()
	for actor, st := range s.analyticsAlerted {
		if now.Sub(st.at) >= s.analyticsCooldown {
			delete(s.analyticsAlerted, actor)
		}
	}
	s.analyticsMu.Unlock()

	for _, f := range s.analytics.ScoreWithBaseline(events, baseline) {
		if analytics.LevelRank(f.Level) < analytics.LevelRank(analytics.LevelHigh) {
			continue // only high/critical are actionable
		}
		// Alert when the actor's risk is newly elevated — its score exceeds the last
		// one we alerted on within the cooldown (a worsening trend), or the cooldown
		// has lapsed and pruned the prior entry (a sustained/recurring incident). A
		// steady state within the cooldown is not re-alerted every pass.
		s.analyticsMu.Lock()
		prev := s.analyticsAlerted[f.Actor]
		newlyElevated := f.Score > prev.score
		if newlyElevated {
			s.analyticsAlerted[f.Actor] = analyticsAlert{score: f.Score, at: now}
		}
		s.analyticsMu.Unlock()
		if !newlyElevated {
			continue
		}

		detail := fmt.Sprintf("actor:%s score:%d level:%s response_level:%s signals:%s events:%d",
			f.Actor, f.Score, f.Level, f.ResponseLevel, f.SignalSummary(), f.Events)
		s.auditAs(ctx, "system-analytics", "analytics.risk_flagged", detail)
		s.log.Warn("threat analytics flagged an actor", "actor", f.Actor, "score", f.Score, "level", f.Level)
		s.alerter.Notify(ctx, alert.Event{
			Type: "analytics.risk_flagged", Actor: f.Actor, Detail: detail, Time: now,
		})

		// Automated response, gentler rung (Phase 86): make an elevated actor
		// prove who they are again. Revoking their portal logins means the next
		// action needs a fresh authentication — which, where MFA is enrolled, is a
		// second factor. It exists because kill-or-nothing is a bad menu: killing
		// a high-risk-but-legitimate operator mid-change is itself an incident, so
		// the response that fits most findings is "prove it", not "get out".
		//
		// It runs BELOW the kill threshold, so a critical actor is killed rather
		// than merely challenged.
		// Gated on ResponseLevel, not Level: a finding whose risk is only failed
		// logins under this name is an attack ON the actor, not BY them, and the
		// attacker chose the name (see analytics.Finding.ResponseScore). It alerts
		// above, but must draw no automated action against the victim.
		if s.analyticsAutoStepUp && f.ResponseLevel == analytics.LevelHigh {
			revoked, rerr := s.store.DeleteSessionsByUsername(ctx, f.Actor)
			resp := fmt.Sprintf("actor:%s action:require-reauth revoked:%d score:%d", f.Actor, revoked, f.Score)
			if rerr != nil {
				resp = fmt.Sprintf("actor:%s action:require-reauth error:%v score:%d", f.Actor, rerr, f.Score)
				s.log.Error("threat analytics could not require re-authentication", "actor", f.Actor, "err", rerr)
			} else {
				s.log.Warn("threat analytics required re-authentication", "actor", f.Actor, "revoked", revoked)
			}
			s.auditAs(ctx, "system-analytics", "analytics.auto_response", resp)
			s.alerter.Notify(ctx, alert.Event{
				Type: "analytics.auto_response", Actor: f.Actor, Detail: resp, Time: now,
			})
		}

		// Automated response: cut off a critical-risk actor's live sessions.
		if s.analyticsAutoKill && f.ResponseLevel == analytics.LevelCritical && s.sessions != nil {
			// See the note in revokeUserSessions: the local count is not the cluster
			// outcome, so the response is audited whether or not this replica hosted
			// any of the actor's sessions.
			{
				killed := s.sessions.KillByActor(f.Actor)
				resp := fmt.Sprintf("actor:%s action:kill-sessions killed_here:%d score:%d", f.Actor, killed, f.Score)
				s.auditAs(ctx, "system-analytics", "analytics.auto_response", resp)
				s.log.Warn("threat analytics killed sessions", "actor", f.Actor, "killed", killed)
				s.alerter.Notify(ctx, alert.Event{
					Type: "analytics.auto_response", Actor: f.Actor, Detail: resp, Time: now,
				})
			}
		}
	}
}
