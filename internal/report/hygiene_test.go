package report

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv1/internal/store"
)

var (
	hyUntil = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	hySince = hyUntil.AddDate(0, 0, -30)
	hyOld   = hySince.AddDate(0, 0, -100)
)

func admin(name string, mutate ...func(*Administrator)) Administrator {
	exp := hyUntil.AddDate(0, 1, 0)
	a := Administrator{HasSecondFactor: true, User: store.User{
		Username: name, Role: "admin", Active: true, CreatedAt: hyOld, TokenHash: "h", TokenExpiresAt: &exp}}
	for _, m := range mutate {
		m(&a)
	}
	return a
}

func signIn(actor string) store.AuditEvent {
	return store.AuditEvent{TS: hyUntil.Add(-time.Hour), Actor: actor, Action: "login", Detail: "user:" + actor}
}

func findingOf(h Hygiene, id string) (HygieneFinding, bool) {
	for _, f := range h.Findings {
		if f.ID == id {
			return f, true
		}
	}
	return HygieneFinding{}, false
}

// TestACleanDeploymentHasNoFindings: two administrators who sign in, have a
// second factor and an expiring token, with MFA required — and the report
// still says which checks it ran, so "nothing found" is not "nothing looked
// at".
func TestACleanDeploymentHasNoFindings(t *testing.T) {
	h := FindHygiene(HygieneInput{
		Admins: []Administrator{admin("ana"), admin("ben")},
		Events: []store.AuditEvent{signIn("ana"), signIn("ben")},
		Since:  hySince, Until: hyUntil, MFARequired: true,
	})
	if len(h.Findings) != 0 {
		t.Fatalf("findings on a clean deployment: %+v", h.Findings)
	}
	if len(h.Checks) != len(HygieneChecks) || len(h.Administrators) != 2 || h.MaxAdmins != DefaultMaxAdmins {
		t.Fatalf("report = %+v", h)
	}
}

// TestEveryHygieneCheckFires builds one deployment that is wrong in every way
// the report knows, and holds each finding to its subjects.
func TestEveryHygieneCheckFires(t *testing.T) {
	used := hyUntil.Add(-48 * time.Hour)
	stale := hySince.Add(-24 * time.Hour)
	past := hyUntil.Add(-time.Hour)
	in := HygieneInput{
		Admins: []Administrator{
			admin("active1"), admin("active2"), admin("active3"), admin("active4"),
			admin("sleeper"), // never signs in
			admin("nofactor", func(a *Administrator) { a.HasSecondFactor = false }),
			admin("forever", func(a *Administrator) { a.User.TokenExpiresAt = nil }),
			admin("gone", func(a *Administrator) { a.User.Active = false }),
			admin("fromdirectory", func(a *Administrator) { a.HasSecondFactor = false; a.User.ExternalID = "00u1" }),
			admin("joiner", func(a *Administrator) { a.User.CreatedAt = hyUntil.AddDate(0, 0, -2) }),
		},
		AgentKeys: []store.AgentKey{
			{Name: "never-used", CreatedAt: hyOld},
			{Name: "went-quiet", CreatedAt: hyOld, LastUsedAt: &stale},
			{Name: "busy", CreatedAt: hyOld, LastUsedAt: &used},
			{Name: "switched-off", CreatedAt: hyOld, Disabled: true},
			{Name: "lapsed", CreatedAt: hyOld, ExpiresAt: &past},
			{Name: "brand-new", CreatedAt: hyUntil.AddDate(0, 0, -1)},
		},
		Apps: []store.AppKey{
			{Name: "pr-checks", OIDCSubject: "repo:acme/web:pull_request"},
			{Name: "deploy", OIDCSubject: "repo:acme/web:ref:refs/heads/main"},
			{Name: "old-pr", OIDCSubject: "repo:acme/old:pull_request", Disabled: true},
			{Name: "keyed", OIDCSubject: ""},
		},
		Events: []store.AuditEvent{
			signIn("active1"), signIn("active2"), signIn("active3"), signIn("active4"),
			signIn("nofactor"), signIn("fromdirectory"),
			signIn(BootstrapActor), signIn(BootstrapActor),
			// A password accepted with the second factor still pending is not
			// use: somebody had the password, which is not the same thing.
			{TS: hyUntil.Add(-time.Hour), Actor: "sleeper", Action: "login", Detail: "user:sleeper scope:mfa_pending"},
			// Outside the window.
			{TS: hySince.Add(-time.Hour), Actor: "sleeper", Action: "login", Detail: "user:sleeper"},
		},
		// Working with a token writes no login row at all: the store's count
		// of the account's own rows is what says "forever" is in use.
		Activity: map[string]int{"forever": 3},
		Since:    hySince, Until: hyUntil, MFARequired: false,
	}
	h := FindHygiene(in)
	want := map[string][]string{
		"dormant_administrator":               {"sleeper"},
		"disabled_administrator":              {"gone"},
		"administrator_without_second_factor": {"nofactor"},
		"second_factor_not_required":          {"PAM_MFA_REQUIRED"},
		"too_many_administrators":             {"active1", "active2", "active3", "active4", "forever", "fromdirectory", "joiner", "nofactor", "sleeper"},
		"administrator_token_never_expires":   {"forever"},
		"shared_administrator_key_in_use":     {BootstrapActor},
		"dormant_agent_key":                   {"never-used", "went-quiet"},
		"workload_binding_unpinned":           {"pr-checks"},
	}
	if len(h.Findings) != len(want) {
		t.Fatalf("%d findings, want %d: %+v", len(h.Findings), len(want), h.Findings)
	}
	for id, subjects := range want {
		f, ok := findingOf(h, id)
		if !ok {
			t.Errorf("no %s finding", id)
			continue
		}
		if strings.Join(f.Subjects, ",") != strings.Join(subjects, ",") {
			t.Errorf("%s subjects = %v, want %v", id, f.Subjects, subjects)
		}
	}
	// What was left out on purpose is counted, not silently dropped.
	if h.NotJudged["dormant_administrator"] != 1 || h.NotJudged["administrator_without_second_factor"] != 1 || h.NotJudged["dormant_agent_key"] != 1 {
		t.Errorf("not_judged = %v", h.NotJudged)
	}
	// Findings come in the order the checks are declared.
	var got []string
	for _, f := range h.Findings {
		got = append(got, f.ID)
	}
	if strings.Join(got, ",") != strings.Join(HygieneChecks, ",") {
		t.Errorf("order = %v, want %v", got, HygieneChecks)
	}
}

// TestTheAdministratorLimitIsTheCallers: the default is five, and a
// deployment that has decided on another number is judged by that one.
func TestTheAdministratorLimitIsTheCallers(t *testing.T) {
	var admins []Administrator
	var events []store.AuditEvent
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		admins = append(admins, admin(n))
		events = append(events, signIn(n))
	}
	in := HygieneInput{Admins: admins, Events: events, Since: hySince, Until: hyUntil, MFARequired: true}
	if _, ok := findingOf(FindHygiene(in), "too_many_administrators"); !ok {
		t.Fatal("six administrators against the default of five raised nothing")
	}
	in.MaxAdmins = 6
	if h := FindHygiene(in); len(h.Findings) != 0 || h.MaxAdmins != 6 {
		t.Fatalf("six administrators against a limit of six: %+v", h)
	}
}

// TestHygieneFindingsAreComplete: every finding the report can raise has a
// theme from the three, a severity, and steps that end in a verification and
// cite only menus and settings that exist.
func TestHygieneFindingsAreComplete(t *testing.T) {
	console, err := os.ReadFile("../web/static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile("../config/config.go")
	if err != nil {
		t.Fatal(err)
	}
	stale := hySince.Add(-24 * time.Hour)
	h := FindHygiene(HygieneInput{
		Admins: []Administrator{
			admin("a"), admin("b"), admin("c"), admin("d"), admin("e"),
			admin("f", func(a *Administrator) { a.HasSecondFactor = false; a.User.TokenExpiresAt = nil }),
			admin("g", func(a *Administrator) { a.User.Active = false }),
		},
		AgentKeys: []store.AgentKey{{Name: "k", CreatedAt: hyOld, LastUsedAt: &stale}},
		Apps:      []store.AppKey{{Name: "pr", OIDCSubject: "repo:o/r:pull_request"}},
		Events:    []store.AuditEvent{signIn("a"), signIn(BootstrapActor)},
		Since:     hySince, Until: hyUntil,
	})
	if len(h.Findings) != len(HygieneChecks) {
		t.Fatalf("this fixture is meant to raise every check; got %d of %d", len(h.Findings), len(HygieneChecks))
	}
	themes := map[string]bool{ThemeHygiene: true, ThemeMisconfiguration: true, ThemeExcessiveAccess: true}
	menu, env := regexp.MustCompile(`\bmenu (\d{1,2})\b`), regexp.MustCompile(`PAM_[A-Z0-9_]+`)
	for _, f := range h.Findings {
		if !themes[f.Theme] || (f.Severity != "high" && f.Severity != "medium") || f.Title == "" || len(f.Detail) < 60 || len(f.Subjects) == 0 {
			t.Errorf("%s is incomplete: %+v", f.ID, f)
		}
		if len(f.Remediation) < 3 || !strings.HasPrefix(f.Remediation[len(f.Remediation)-1], "Verify: ") {
			t.Errorf("%s: steps must number at least three and end in a verification: %v", f.ID, f.Remediation)
		}
		for _, step := range append([]string{f.Detail}, f.Remediation...) {
			for _, m := range menu.FindAllStringSubmatch(step, -1) {
				if !strings.Contains(string(console), "line("+m[1]+", ") {
					t.Errorf("%s cites menu %s, which is not on the main menu", f.ID, m[1])
				}
			}
			for _, name := range env.FindAllString(step, -1) {
				if !strings.Contains(string(config), `"`+name+`"`) {
					t.Errorf("%s cites %s, which the configuration loader does not read", f.ID, name)
				}
			}
		}
	}
}

// TestNotOwnActivityNamesTheRowsAStrangerCanWrite pins the exclusion list the
// store is asked to apply: the four actions that carry an unproven name, and
// `login`, whose completed sign-ins are added back from the detail.
func TestNotOwnActivityNamesTheRowsAStrangerCanWrite(t *testing.T) {
	got := strings.Join(NotOwnActivity(), ",")
	if got != "api.auth_failed,login,login.challenge,login.failed,proxy.auth_failed" {
		t.Fatalf("NotOwnActivity() = %s", got)
	}
}

// TestWorkloadSubjectUnpinned is Phase 311's rule for GitHub subjects: a
// pull-request subject that pins neither a ref nor an environment is
// unpinned; every other shape, and every other issuer's subject, is not
// judged as one.
func TestWorkloadSubjectUnpinned(t *testing.T) {
	cases := map[string]bool{
		"repo:acme/web:pull_request":                       true,
		"repo:acme/web:ref:refs/heads/main":                false,
		"repo:acme/web:ref:refs/tags/v1.2.0":               false,
		"repo:acme/web:environment:production":             false,
		"repo:acme/web:environment:pull_request":           false, // an environment that happens to be named so
		"system:serviceaccount:payments:deployer":          false,
		"0f3c9a7e-1d2b-4c5d-9e8f-7a6b5c4d3e2f":             false,
		"repo:acme/web":                                    false,
		"repository_owner:acme:repo:acme/web:pull_request": false, // a custom template; judged only in GitHub's default shape
	}
	for sub, want := range cases {
		if got := WorkloadSubjectUnpinned(sub); got != want {
			t.Errorf("WorkloadSubjectUnpinned(%q) = %v, want %v", sub, got, want)
		}
	}
}
