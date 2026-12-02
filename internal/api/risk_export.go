package api

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv1/internal/analytics"
	"github.com/morandeirachema/pamv1/internal/csvcell"
)

// Risk findings as a spreadsheet (Phase 312), after BeyondTrust Identity
// Security Insights 26.11's Findings Explorer: every finding in one grid,
// exported with what it means and what to do, for the team that has to act
// on it. GET /api/analytics/risk?format=csv.
//
// One row per finding and signal: a finding is a sum of signals, and each
// signal has its own technique, meaning and remediation (Phase 305), so a
// row per signal is the grain a remediation owner can work from. The
// finding's own columns repeat on each of its rows, so any row can be
// filtered or sorted alone. The review standing on the finding (Phase 307)
// is carried too, so an export says which findings somebody has already
// looked at.
//
// Every text cell goes through csvcell.Neutralize: an actor is whatever name
// a failed login presented, and a spreadsheet would run a cell that starts
// with `=` as a formula.

// riskCSVHeader names the export's columns, in order.
var riskCSVHeader = []string{
	"actor", "score", "level", "response_level", "signal", "count", "points",
	"theme", "attack_technique", "attack_name", "nist_800_53", "meaning", "remediation",
	"review_status", "review_by", "review_until", "review_stale", "first_seen", "last_seen",
}

// writeRiskCSV writes findings as riskCSVHeader rows and returns how many
// rows it wrote, not counting the header.
func writeRiskCSV(w io.Writer, findings []reviewedFinding) (int, error) {
	cw := csv.NewWriter(w)
	if err := cw.Write(riskCSVHeader); err != nil {
		return 0, err
	}
	rows := 0
	for _, f := range findings {
		status, by, until, stale := "", "", "", ""
		if f.Review != nil {
			status, by = f.Review.Status, f.Review.By
			until, stale = f.Review.Until.UTC().Format(time.RFC3339), strconv.FormatBool(f.Review.Stale)
		}
		for _, sig := range f.Signals {
			info, _ := analytics.Describe(sig.Name)
			steps := make([]string, len(info.Remediation))
			for i, st := range info.Remediation {
				steps[i] = strconv.Itoa(i+1) + ". " + st
			}
			row := []string{
				csvcell.Neutralize(f.Actor), strconv.Itoa(f.Score), f.Level, f.ResponseLevel,
				sig.Name, strconv.Itoa(sig.Count), strconv.Itoa(sig.Points),
				string(info.Theme), info.Attack.ID, csvcell.Neutralize(info.Attack.Name), strings.Join(info.NIST, " "),
				csvcell.Neutralize(info.Meaning), csvcell.Neutralize(strings.Join(steps, " ")),
				status, csvcell.Neutralize(by), until, stale,
				f.FirstTS.UTC().Format(time.RFC3339), f.LastTS.UTC().Format(time.RFC3339),
			}
			if err := cw.Write(row); err != nil {
				return rows, err
			}
			rows++
		}
	}
	cw.Flush()
	return rows, cw.Error()
}
