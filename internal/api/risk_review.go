package api

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/morandeirachema/pamv2/internal/analytics"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/report"
	"github.com/morandeirachema/pamv2/internal/store"
)

// A risk finding has a status (Phase 307).
//
// A finding is recomputed from the audit trail on every read, so until now
// nothing about it could be remembered: the same expected spike was re-read
// by every operator who opened the screen, and nobody's judgment of it was
// on the record. A review is that judgment — who looked, when, what they
// decided and why, and until when it stands.
//
// Four rules:
//
//   - It is an ANNOTATION. A review changes no score, silences no alert and
//     stops no automated response. If "expected" could switch off auto-kill,
//     the first thing an intruder with an auditor's token would do is mark
//     their own tracks expected.
//   - Nobody reviews a finding about themselves.
//   - It does not outlive what was looked at. A review records the score it
//     was made against; when the finding's score has since RISEN it is
//     reported as stale, not hidden. And it expires — a day by default, a
//     week at most.
//   - It lives in the audit trail (`analytics.review`), not in a table of
//     its own: the trail is already the hash-chained record of who decided
//     what, and a judgment about the trail belongs in it.

// Review statuses. "open" withdraws an earlier review.
const (
	reviewExpected      = "expected"      // looked at; it is known, legitimate work
	reviewInvestigating = "investigating" // somebody is on it
	reviewConfirmed     = "confirmed"     // it is real, and being handled
	reviewOpen          = "open"          // nobody's judgment stands
)

const (
	riskReviewAction     = "analytics.review"
	defaultReviewHours   = 24
	maxReviewHours       = 7 * 24
	minReviewReasonRunes = 8
	maxReviewReasonRunes = 500
	// maxReviewActorBytes bounds the actor written to the row. A longer one
	// is refused rather than truncated: a truncated name would be a review
	// of nobody.
	maxReviewActorBytes = 256
	// maxReviewActors bounds one bulk review (Phase 312).
	maxReviewActors = 100
)

// riskReview is the standing judgment of one actor's finding.
type riskReview struct {
	Status string    `json:"status"`
	Reason string    `json:"reason"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
	Until  time.Time `json:"until"`
	// Score is the finding's score when it was reviewed.
	Score int `json:"score"`
	// Stale is true when the finding has since scored HIGHER than what was
	// reviewed: the judgment was about less than is there now.
	Stale bool `json:"stale"`
}

// reviewedFinding is a finding with the review that covers it, if any.
type reviewedFinding struct {
	analytics.Finding
	Review *riskReview `json:"review,omitempty"`
}

// riskReviews returns the review standing for each actor at now: the latest
// `analytics.review` row about them, unless it has expired or withdrew the
// one before it ("open"). One bounded read — no review lives longer than
// maxReviewHours, so nothing older can still stand.
func (s *Server) riskReviews(ctx context.Context, now time.Time) (map[string]riskReview, error) {
	events, err := s.store.ExportAuditActions(ctx, now.Add(-maxReviewHours*time.Hour), now.Add(time.Second), []string{riskReviewAction})
	if err != nil {
		return nil, err
	}
	out := map[string]riskReview{}
	for _, e := range events { // oldest first: a later row replaces an earlier one
		actor, rv, ok := parseRiskReview(e)
		if !ok {
			continue
		}
		if rv.Status == reviewOpen || !rv.Until.After(now) {
			delete(out, actor)
			continue
		}
		out[actor] = rv
	}
	return out, nil
}

// parseRiskReview reads one `analytics.review` row back. The fields are read
// with the quote-aware reader, so a reason that contains `status:` or
// `actor:` is one quoted value and decides nothing.
func parseRiskReview(e store.AuditEvent) (actor string, rv riskReview, ok bool) {
	actor = unquoteField(report.Field(e.Detail, "actor"))
	status := report.Field(e.Detail, "status")
	until, err := time.Parse(time.RFC3339, report.Field(e.Detail, "until"))
	score, serr := strconv.Atoi(report.Field(e.Detail, "score"))
	if actor == "" || !validReviewStatus(status) || err != nil || serr != nil {
		return "", riskReview{}, false
	}
	return actor, riskReview{
		Status: status, Reason: unquoteField(report.Field(e.Detail, "reason")),
		By: e.Actor, At: e.TS, Until: until, Score: score,
	}, true
}

// unquoteField undoes auditField's quoting; a value that was written plain
// comes back unchanged.
func unquoteField(v string) string {
	if strings.HasPrefix(v, `"`) {
		if u, err := strconv.Unquote(v); err == nil {
			return u
		}
	}
	return v
}

func validReviewStatus(s string) bool {
	switch s {
	case reviewExpected, reviewInvestigating, reviewConfirmed, reviewOpen:
		return true
	}
	return false
}

// withReviews attaches to each finding the review standing for its actor.
func withReviews(findings []analytics.Finding, reviews map[string]riskReview) []reviewedFinding {
	out := make([]reviewedFinding, 0, len(findings))
	for _, f := range findings {
		rf := reviewedFinding{Finding: f}
		if rv, ok := reviews[f.Actor]; ok {
			rv.Stale = f.Score > rv.Score
			rf.Review = &rv
		}
		out = append(out, rf)
	}
	return out
}

// reviewRisk is POST /api/analytics/reviews: record a judgment of one actor's
// current finding — or, with "actors", of several at once (Phase 312, after
// BeyondTrust Insights 26.11's bulk status update). Body: {"actor" | "actors",
// "status", "reason", "hours"}.
//
// A bulk review is the same review written once per actor: one
// `analytics.review` row each, at that actor's own score, so every later read
// and every staleness check works exactly as for a single one. It is all or
// nothing up to the writing: every actor is checked first — none may be the
// caller, each must have a finding now — and nothing is written if one fails.
func (s *Server) reviewRisk(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Actor  string   `json:"actor"`
		Actors []string `json:"actors"`
		Status string   `json:"status"`
		Reason string   `json:"reason"`
		Hours  int      `json:"hours"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Reason = strings.Join(strings.Fields(in.Reason), " ")
	bulk := in.Actors != nil
	actors := in.Actors
	if !bulk {
		actors = []string{in.Actor}
	}
	seen := map[string]bool{}
	for _, a := range actors {
		if a == "" || len(a) > maxReviewActorBytes {
			writeError(w, http.StatusUnprocessableEntity, "actor is required")
			return
		}
		if seen[a] {
			writeError(w, http.StatusUnprocessableEntity, "actors must not repeat")
			return
		}
		seen[a] = true
	}
	switch {
	case bulk && in.Actor != "":
		writeError(w, http.StatusUnprocessableEntity, "give actor or actors, not both")
		return
	case len(actors) == 0 || len(actors) > maxReviewActors:
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("actors must name 1 to %d actors", maxReviewActors))
		return
	case !validReviewStatus(in.Status):
		writeError(w, http.StatusUnprocessableEntity, "status must be expected, investigating, confirmed or open")
		return
	case in.Hours < 0 || in.Hours > maxReviewHours:
		writeError(w, http.StatusUnprocessableEntity, fmt.Sprintf("hours must be 1-%d (default %d)", maxReviewHours, defaultReviewHours))
		return
	}
	if n := utf8.RuneCountInString(in.Reason); n < minReviewReasonRunes || n > maxReviewReasonRunes {
		writeError(w, http.StatusUnprocessableEntity,
			fmt.Sprintf("reason must be %d-%d characters: say what you looked at", minReviewReasonRunes, maxReviewReasonRunes))
		return
	}
	if in.Hours == 0 {
		in.Hours = defaultReviewHours
	}
	ctx := r.Context()
	// Nobody reviews a finding about themselves. Checked before the finding
	// is looked up, so the refusal does not say whether there is one.
	if p := principalFrom(ctx); p != nil && namesPerson(seen, p.Name) {
		s.audit(ctx, "analytics.review_denied", "actor:"+auditField(p.Name, maxReviewActorBytes)+" reason:self")
		writeError(w, http.StatusForbidden, "a finding about you is reviewed by someone else")
		return
	}
	// A review is of a finding that exists now, at the score it has now.
	now := time.Now()
	events, err := s.store.ExportAudit(ctx, now.Add(-s.analyticsWindow), time.Time{})
	if err != nil {
		storeError(w, err)
		return
	}
	current := map[string]analytics.Finding{}
	for _, f := range s.analytics.Score(events) {
		current[f.Actor] = f
	}
	for _, a := range actors {
		if _, ok := current[a]; !ok {
			msg := "no finding for that actor in the current window"
			if bulk {
				msg = "no finding in the current window for " + a + "; nothing was recorded"
			}
			writeError(w, http.StatusNotFound, msg)
			return
		}
	}
	until := now.Add(time.Duration(in.Hours) * time.Hour).UTC().Truncate(time.Second)
	by := ""
	if p := principalFrom(ctx); p != nil {
		by = p.Name
	}
	out := make([]reviewedOut, 0, len(actors))
	for i, a := range actors {
		found := current[a]
		// Fail closed: the row IS the review (there is no table behind it),
		// so a row that was not written is a review that does not exist, and
		// the answer must not say otherwise (Phase 308). In a bulk review the
		// rows already written stand, and the answer says how many.
		if err := s.auditAs(ctx, actorFrom(ctx), riskReviewAction, fmt.Sprintf("actor:%s status:%s score:%d level:%s until:%s reason:%s",
			auditField(a, maxReviewActorBytes), in.Status, found.Score, found.Level, until.Format(time.RFC3339), auditField(in.Reason, maxReviewReasonRunes*4))); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error":    "audit log unavailable; a review is its audit row, so the rest were not recorded",
				"recorded": i,
			})
			return
		}
		out = append(out, reviewedOut{Actor: a, riskReview: riskReview{
			Status: in.Status, Reason: in.Reason, By: by, At: now.UTC(), Until: until, Score: found.Score,
		}})
	}
	if !bulk {
		writeJSON(w, http.StatusCreated, out[0].riskReview)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"reviews": out, "recorded": len(out)})
}

// reviewedOut is one review of a bulk review's answer: the actor it is about
// and the review recorded.
type reviewedOut struct {
	Actor string `json:"actor"`
	riskReview
}

// namesPerson reports whether any name in set is name's person
// (auth.SamePerson): the finding names an actor as the audit trail spelled
// them, which need not be how the reviewer signed in.
func namesPerson(set map[string]bool, name string) bool {
	for n := range set {
		if auth.SamePerson(n, name) {
			return true
		}
	}
	return false
}
