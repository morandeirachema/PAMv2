package analytics

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/store"
)

// TestEverySignalIsInTheCatalog reads the engine's own source for the names
// it can add to a finding and holds the catalog to exactly that set. A new
// signal with no entry would reach an operator as a bare name again; an
// entry for a signal the engine dropped would describe something that can
// never fire.
func TestEverySignalIsInTheCatalog(t *testing.T) {
	src, err := os.ReadFile("analytics.go")
	if err != nil {
		t.Fatal(err)
	}
	engine := map[string]bool{}
	for _, m := range regexp.MustCompile(`\badd\("([a-z_]+)"`).FindAllStringSubmatch(string(src), -1) {
		engine[m[1]] = true
	}
	if len(engine) < 10 {
		t.Fatalf("found only %d signals in analytics.go; the pattern no longer matches how they are added", len(engine))
	}
	described := map[string]bool{}
	for _, s := range Catalog() {
		if described[s.Name] {
			t.Errorf("%s is in the catalog twice", s.Name)
		}
		described[s.Name] = true
		if !engine[s.Name] {
			t.Errorf("the catalog describes %s, which the engine never raises", s.Name)
		}
	}
	var missing []string
	for name := range engine {
		if !described[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("signals the engine raises with no catalog entry: %v", missing)
	}
}

// TestEveryCatalogEntryIsComplete: one theme from the fixed set, one
// well-formed technique with its tactic, at least one control, a meaning, and
// steps that end by saying how to check they worked.
func TestEveryCatalogEntryIsComplete(t *testing.T) {
	themes := map[Theme]bool{ThemeRiskyBehavior: true, ThemeIndicatorOfAttack: true, ThemeIndicatorOfCompromise: true}
	techID, tacticID := regexp.MustCompile(`^T\d{4}$`), regexp.MustCompile(`^TA\d{4}$`)
	control := regexp.MustCompile(`^[A-Z]{2}-\d{1,2}(\(\d{1,2}\))?$`)
	for _, s := range Catalog() {
		if !themes[s.Theme] {
			t.Errorf("%s: theme %q is not one of the three", s.Name, s.Theme)
		}
		if !techID.MatchString(s.Attack.ID) || !tacticID.MatchString(s.Attack.TacticID) || s.Attack.Name == "" || s.Attack.Tactic == "" {
			t.Errorf("%s: incomplete technique %+v", s.Name, s.Attack)
		}
		if !strings.HasSuffix(s.Attack.Reference, "/"+s.Attack.ID+"/") {
			t.Errorf("%s: reference %q does not point at %s", s.Name, s.Attack.Reference, s.Attack.ID)
		}
		if len(s.NIST) == 0 {
			t.Errorf("%s: no NIST control", s.Name)
		}
		for _, c := range s.NIST {
			if !control.MatchString(c) {
				t.Errorf("%s: %q is not shaped like an 800-53 control", s.Name, c)
			}
		}
		if s.Title == "" || len(s.Meaning) < 60 {
			t.Errorf("%s: title or meaning missing", s.Name)
		}
		if len(s.Remediation) < 3 {
			t.Errorf("%s: %d remediation steps, want at least 3", s.Name, len(s.Remediation))
			continue
		}
		if last := s.Remediation[len(s.Remediation)-1]; !strings.HasPrefix(last, "Verify: ") {
			t.Errorf("%s: the last step must say how to verify, got %q", s.Name, last)
		}
		// The flag an operator reads must be the rule the response obeys.
		if s.ResponseEligible == responseExcludedSignals[s.Name] {
			t.Errorf("%s: response_eligible=%v contradicts responseExcludedSignals", s.Name, s.ResponseEligible)
		}
	}
}

// TestRemediationCitesOnlyMenusAndSettingsThatExist: a step that sends an
// operator to a menu the console does not have, or to a setting the server
// does not read, is worse than no step. Every "menu N" must be a line of the
// main menu, and every PAM_* name must appear in the configuration loader
// (a trailing `*` names a family).
func TestRemediationCitesOnlyMenusAndSettingsThatExist(t *testing.T) {
	console, err := os.ReadFile("../web/static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile("../config/config.go")
	if err != nil {
		t.Fatal(err)
	}
	// One pam-server reads both halves' settings (PAMv2's Phase 7); the agent
	// broker's signals (Phase 13) cite its own.
	agentConfig, err := os.ReadFile("../agents/config/config.go")
	if err != nil {
		t.Fatal(err)
	}
	config = append(config, agentConfig...)
	menu := regexp.MustCompile(`\bmenu (\d{1,2})\b`)
	env := regexp.MustCompile(`PAM_[A-Z0-9_]+\*?`)
	cited := 0
	for _, s := range Catalog() {
		for _, step := range s.Remediation {
			for _, m := range menu.FindAllStringSubmatch(step, -1) {
				cited++
				if !strings.Contains(string(console), "line("+m[1]+", ") {
					t.Errorf("%s cites menu %s, which is not on the main menu", s.Name, m[1])
				}
			}
			for _, name := range env.FindAllString(step, -1) {
				cited++
				if !strings.Contains(string(config), `"`+strings.TrimSuffix(name, "*")) {
					t.Errorf("%s cites %s, which the configuration loader does not read", s.Name, name)
				}
			}
		}
	}
	if cited < 20 {
		t.Fatalf("only %d menu and setting citations found; the patterns no longer match the steps", cited)
	}
}

// TestSignalsCarryTheirClassification: what the catalog says reaches the
// finding itself.
func TestSignalsCarryTheirClassification(t *testing.T) {
	e := New(DefaultConfig())
	events := []store.AuditEvent{ev("mallory", "breakglass.access", businessTime())}
	for i := 0; i < 4; i++ {
		events = append(events, ev("mallory", "login.failed", businessTime()))
	}
	findings := e.Score(events)
	if len(findings) != 1 {
		t.Fatalf("findings = %+v", findings)
	}
	bg, _ := signalOf(findings[0], "break_glass")
	if bg.Theme != ThemeRiskyBehavior || bg.Attack != "T1078" {
		t.Fatalf("break_glass = %+v, want risky_behavior / T1078", bg)
	}
	af, _ := signalOf(findings[0], "auth_failure")
	if af.Theme != ThemeIndicatorOfAttack || af.Attack != "T1110" {
		t.Fatalf("auth_failure = %+v, want indicator_of_attack / T1110", af)
	}
}
