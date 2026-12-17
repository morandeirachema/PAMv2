package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/dirgroups"
	"github.com/morandeirachema/pamv2/internal/keyscan"
	"github.com/morandeirachema/pamv2/internal/report"
)

// Report windows (Phase 277). Every report reads the audit trail for its
// window into memory, so the window is bounded: a year is the longest
// question a reviewer asks of this report, and a year of rows is what the
// NIS2 export already loads.
const (
	defaultUnusedDays  = 30
	maxReportWindow    = 366 * 24 * time.Hour
	defaultStatsWindow = 7 * 24 * time.Hour
)

// reportUnused is GET /api/reports/unused?days=N: the stored users that
// neither signed in nor connected in the last N days (default 30, 1–366),
// and the targets nobody connected to. A review read, so CapReadAudit.
func (s *Server) reportUnused(w http.ResponseWriter, r *http.Request) {
	days := defaultUnusedDays
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 366 {
			writeError(w, http.StatusUnprocessableEntity, "days must be 1-366")
			return
		}
		days = n
	}
	until := time.Now().UTC()
	since := until.AddDate(0, 0, -days)
	ctx := r.Context()
	events, err := s.store.ExportAuditActions(ctx, since, until, report.Actions())
	if err != nil {
		storeError(w, err)
		return
	}
	users, err := s.store.ListUsers(ctx, 0, 0)
	if err != nil {
		storeError(w, err)
		return
	}
	targets, err := s.store.ListTargets(ctx, 0, 0)
	if err != nil {
		storeError(w, err)
		return
	}
	out := report.FindUnused(users, targets, events, since, until)
	s.audit(ctx, "report.view", "report:unused days:"+strconv.Itoa(days)+
		" users:"+strconv.Itoa(len(out.Users))+" targets:"+strconv.Itoa(len(out.Targets)))
	writeJSON(w, http.StatusOK, out)
}

// reportHygiene is GET /api/reports/hygiene?days=N&max_admins=M (Phase 306):
// findings about PAMv1's own privileged accounts — administrators nobody
// uses, without a second factor, with a token that never expires, too many
// of them, the bootstrap key in daily use, agent keys left behind. Each
// finding names its subjects and what to do. Read-only and audited.
//
// An administrator is an account whose role or permission profile holds
// manage_users: whoever can mint another account can reach everything else.
func (s *Server) reportHygiene(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	days := defaultUnusedDays
	if v := q.Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 366 {
			writeError(w, http.StatusUnprocessableEntity, "days must be 1-366")
			return
		}
		days = n
	}
	maxAdmins := report.DefaultMaxAdmins
	if v := q.Get("max_admins"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			writeError(w, http.StatusUnprocessableEntity, "max_admins must be 1-1000")
			return
		}
		maxAdmins = n
	}
	until := time.Now().UTC()
	since := until.AddDate(0, 0, -days)
	ctx := r.Context()
	// Two reads, neither of them the whole trail (the rule since Phase 281).
	// The store counts each actor's rows itself, leaving out the ones a
	// stranger can write under a name and every `login` row — because a login
	// still waiting for its second factor is a password somebody had, not
	// use, and only the detail tells the two apart. The completed sign-ins
	// are then read back from the few actions the other reports count.
	activity, err := s.store.AuditActivityByActor(ctx, since, until, report.NotOwnActivity())
	if err != nil {
		storeError(w, err)
		return
	}
	events, err := s.store.ExportAuditActions(ctx, since, until, report.Actions())
	if err != nil {
		storeError(w, err)
		return
	}
	users, err := s.store.ListUsers(ctx, 0, 0)
	if err != nil {
		storeError(w, err)
		return
	}
	enrollments, err := s.store.ListMFAEnrollments(ctx)
	if err != nil {
		storeError(w, err)
		return
	}
	totp := map[string]bool{}
	for _, e := range enrollments {
		if e.Confirmed {
			totp[e.Username] = true
		}
	}
	var admins []report.Administrator
	capsOf := map[string]auth.CapSet{} // by role or profile name; nil = unresolvable
	for _, u := range users {
		caps, seen := capsOf[u.Role]
		if !seen {
			// A role that resolves to nothing confers nothing, exactly as at
			// sign-in, so its holder is not an administrator.
			caps, _ = s.capsForGrant(ctx, u.Role)
			capsOf[u.Role] = caps
		}
		if !caps[auth.CapManageUsers] {
			continue
		}
		a := report.Administrator{User: u, HasSecondFactor: totp[u.Username]}
		if !a.HasSecondFactor {
			keys, kerr := s.store.ListWebAuthnCredentials(ctx, u.Username)
			if kerr != nil {
				storeError(w, kerr)
				return
			}
			a.HasSecondFactor = len(keys) > 0
		}
		admins = append(admins, a)
	}
	apps, err := s.store.ListAppKeys(ctx)
	if err != nil {
		storeError(w, err)
		return
	}
	out := report.FindHygiene(report.HygieneInput{
		Admins: admins, Apps: apps, Activity: activity, Events: events,
		Since: since, Until: until, MaxAdmins: maxAdmins, MFARequired: s.rt().mfaRequired,
	})
	// Standing SSH keys (PAMv2's Phase 28): the latest scans' findings. With
	// no scan made the checks did not run, and the report says so by not
	// listing them.
	if scans, _, keyFindings, kerr := s.sshKeyEstate(ctx); kerr != nil {
		storeError(w, kerr)
		return
	} else if len(scans) > 0 {
		out.Checks = append(out.Checks, keyscan.Checks...)
		out.Findings = append(out.Findings, sshKeyHygiene(keyFindings)...)
	}
	// Just-in-time directory groups (PAMv2's Phase 33): each managed group's
	// latest reading. Before the first reading the checks did not run.
	if recs, gerr := s.managedReconciles(ctx); gerr != nil {
		storeError(w, gerr)
		return
	} else if len(recs) > 0 {
		out.Checks = append(out.Checks, dirgroups.Checks...)
		out.Findings = append(out.Findings, directoryGroupHygiene(recs)...)
	}
	ids := make([]string, 0, len(out.Findings))
	for _, f := range out.Findings {
		ids = append(ids, f.ID)
	}
	s.audit(ctx, "report.view", "report:hygiene days:"+strconv.Itoa(days)+
		" administrators:"+strconv.Itoa(len(out.Administrators))+" findings:"+strconv.Itoa(len(ids))+
		" ids:"+strings.Join(ids, ","))
	writeJSON(w, http.StatusOK, out)
}

// reportConnections is GET /api/reports/connections?since=&until=&format=:
// connection statistics over the window (RFC 3339 bounds, default the last
// seven days), as JSON totals or, with format=csv, one row per connection
// for a spreadsheet.
func (s *Server) reportConnections(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since, err := parseTimeParam(q.Get("since"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "since must be RFC3339")
		return
	}
	until, err := parseTimeParam(q.Get("until"))
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "until must be RFC3339")
		return
	}
	if until.IsZero() {
		until = time.Now().UTC()
	}
	if since.IsZero() {
		since = until.Add(-defaultStatsWindow)
	}
	format := q.Get("format")
	switch {
	case !since.Before(until):
		writeError(w, http.StatusUnprocessableEntity, "since must be before until")
		return
	case until.Sub(since) > maxReportWindow:
		writeError(w, http.StatusUnprocessableEntity, "the window may not exceed 366 days")
		return
	case format != "" && format != "json" && format != "csv":
		writeError(w, http.StatusUnprocessableEntity, `format must be "json" or "csv"`)
		return
	}
	ctx := r.Context()
	events, err := s.store.ExportAuditActions(ctx, since, until, report.Actions())
	if err != nil {
		storeError(w, err)
		return
	}
	conns := report.Connections(events)
	if format == "" {
		format = "json"
	}
	s.audit(ctx, "report.view", "report:connections format:"+format+
		" since:"+since.UTC().Format(time.RFC3339)+" until:"+until.UTC().Format(time.RFC3339)+
		" rows:"+strconv.Itoa(len(conns)))
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="pamv1-connections.csv"`)
		if err := report.WriteConnectionsCSV(w, conns); err != nil {
			s.log.Error("connections csv", "err", err)
		}
		return
	}
	writeJSON(w, http.StatusOK, report.Summarize(conns, since, until))
}
