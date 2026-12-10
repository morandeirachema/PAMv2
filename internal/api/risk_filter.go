package api

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/morandeirachema/pamv2/internal/analytics"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// Findings filtered by what they are (PAMv2's Phase 13): a playbook asks for
// its own findings instead of reading every one. Each filter narrows; none
// changes a score. They apply to GET /api/analytics/risk (and its CSV), and
// the catalog's to GET /api/analytics/signals.
//
//	actor      one actor, as a person is named (auth.CanonicalName)
//	signal     a finding raising that signal (e.g. vault_sweep)
//	theme      a finding raising a signal of that theme
//	technique  a finding raising a signal that is evidence of that MITRE
//	           ATT&CK technique (T1078; T1078.004 also matches T1078)
//	tactic     … of a technique of that tactic (TA0006)
//	nist       … that supports that NIST SP 800-53 control (AC-2)
//	review     the finding's review standing: expected, investigating,
//	           confirmed, or none

// signalFilter is what a filter asks of one signal of the catalog.
type signalFilter struct {
	signal, theme, technique, tactic, nist string
}

func (f signalFilter) empty() bool { return f == signalFilter{} }

// matches reports whether the catalog's signal passes every set field.
func (f signalFilter) matches(info analytics.SignalInfo) bool {
	switch {
	case f.signal != "" && info.Name != f.signal:
		return false
	case f.theme != "" && string(info.Theme) != f.theme:
		return false
	case f.technique != "" && info.Attack.ID != f.technique && !strings.HasPrefix(f.technique, info.Attack.ID+"."):
		return false
	case f.tactic != "" && !strings.EqualFold(info.Attack.TacticID, f.tactic):
		return false
	case f.nist != "" && !slices.ContainsFunc(info.NIST, func(c string) bool { return strings.EqualFold(c, f.nist) }):
		return false
	}
	return true
}

// parseSignalFilter reads the catalog's filters from q.
func parseSignalFilter(q url.Values) (signalFilter, error) {
	f := signalFilter{
		signal: strings.TrimSpace(q.Get("signal")), theme: strings.TrimSpace(q.Get("theme")),
		technique: strings.ToUpper(strings.TrimSpace(q.Get("technique"))), tactic: strings.TrimSpace(q.Get("tactic")),
		nist: strings.TrimSpace(q.Get("nist")),
	}
	if f.signal != "" {
		if _, ok := analytics.Describe(f.signal); !ok {
			return f, fmt.Errorf("signal %q is not one the engine raises (GET /api/analytics/signals)", f.signal)
		}
	}
	if f.theme != "" && f.theme != string(analytics.ThemeRiskyBehavior) && f.theme != string(analytics.ThemeIndicatorOfAttack) && f.theme != string(analytics.ThemeIndicatorOfCompromise) {
		return f, fmt.Errorf("theme must be risky_behavior, indicator_of_attack or indicator_of_compromise")
	}
	return f, nil
}

// findingFilter is a signal filter, an actor and a review standing.
type findingFilter struct {
	signalFilter
	actor, review string
}

// parseFindingFilter reads the findings' filters from q.
func parseFindingFilter(q url.Values) (findingFilter, error) {
	sf, err := parseSignalFilter(q)
	if err != nil {
		return findingFilter{}, err
	}
	f := findingFilter{signalFilter: sf, review: strings.TrimSpace(q.Get("review"))}
	if a := strings.TrimSpace(q.Get("actor")); a != "" {
		f.actor = auth.CanonicalName(a)
	}
	switch f.review {
	case "", "none", reviewExpected, reviewInvestigating, reviewConfirmed:
	default:
		return f, fmt.Errorf("review must be expected, investigating, confirmed or none")
	}
	return f, nil
}

// apply keeps the findings that pass every filter.
func (f findingFilter) apply(in []reviewedFinding) []reviewedFinding {
	out := in[:0:0]
	for _, rf := range in {
		if f.actor != "" && auth.CanonicalName(rf.Actor) != f.actor {
			continue
		}
		switch {
		case f.review == "none" && rf.Review != nil:
			continue
		case f.review != "" && f.review != "none" && (rf.Review == nil || rf.Review.Status != f.review):
			continue
		}
		if !f.signalFilter.empty() && !slices.ContainsFunc(rf.Signals, func(s analytics.Signal) bool {
			info, ok := analytics.Describe(s.Name)
			return ok && f.signalFilter.matches(info)
		}) {
			continue
		}
		out = append(out, rf)
	}
	return out
}
