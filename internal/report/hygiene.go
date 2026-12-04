package report

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// The hygiene report (Phase 306) asks of PAMv1's own privileged accounts
// what a PAM asks of everybody else's: who can administer this, are they
// all still here, do they all have a second factor, and what was left
// behind that nobody uses.
//
// It is the counterpart of the risk engine, not part of it. The engine
// scores what actors DID in a window; these are facts about how the
// deployment is SET UP, true whether or not anybody does anything — which
// is why they carry the three themes the signal catalog leaves unused.

// Hygiene themes, after BeyondTrust Identity Security Insights 26.10.1.
const (
	ThemeHygiene          = "hygiene"
	ThemeMisconfiguration = "misconfiguration"
	ThemeExcessiveAccess  = "excessive_access"
)

// DefaultMaxAdmins is how many active administrators a deployment may have
// before too_many_administrators is raised. Five is not a law: it is the
// point past which "who can change everything here?" stops having an answer
// people can say from memory.
const DefaultMaxAdmins = 5

// BootstrapActor is the audit actor of the bootstrap PAM_API_KEY.
const BootstrapActor = "bootstrap-admin"

// NotOwnActivity is the audit actions that must NOT count as an account's
// own activity. Four carry a name nobody proved — a failed or challenged
// login records the username that was presented, a rejected key whoever it
// claimed to be — so they say somebody tried the account, not that its owner
// used it. `login` is left out whole and its completed sign-ins added back
// from the detail (see HygieneInput).
func NotOwnActivity() []string {
	return []string{"api.auth_failed", "login", "login.challenge", "login.failed", "proxy.auth_failed"}
}

// Administrator is a stored account that can manage other accounts — the
// caller decides which those are, because that takes the role and profile
// tables. HasSecondFactor means a confirmed TOTP enrollment or at least one
// registered WebAuthn authenticator.
type Administrator struct {
	User            store.User
	HasSecondFactor bool
}

// HygieneInput is everything FindHygiene judges.
//
// An account is IN USE when it left a row of its own in the window: any
// audit row at all, other than the ones a stranger can write under a name.
// Activity is that count per actor, made by the store without the actions in
// NotOwnActivity; Events are the rows for Actions() over the same window,
// from which the completed sign-ins are added back.
//
// "A sign-in or an opened session", the unused report's definition, is not
// enough here: a stored user signs on to the console with their token, which
// writes no `login` row, so an administrator who managed users all day and
// never opened a session would read as dormant. Found by driving this
// report in a browser.
type HygieneInput struct {
	Admins      []Administrator
	AgentKeys   []store.AgentKey
	Apps        []store.AppKey // for workload_binding_unpinned (Phase 311)
	Activity    map[string]int
	Events      []store.AuditEvent
	Since       time.Time
	Until       time.Time
	MaxAdmins   int  // <= 0 means DefaultMaxAdmins
	MFARequired bool // PAM_MFA_REQUIRED
}

// HygieneFinding is one thing wrong, with who it is about and what to do.
type HygieneFinding struct {
	ID       string   `json:"id"`
	Theme    string   `json:"theme"`
	Severity string   `json:"severity"` // high | medium
	Title    string   `json:"title"`
	Subjects []string `json:"subjects"`
	Detail   string   `json:"detail"`
	// Remediation ends, like a signal's, with how to verify.
	Remediation []string `json:"remediation"`
}

// Hygiene is the report.
type Hygiene struct {
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
	// Administrators is every active account that can manage others, so the
	// number behind too_many_administrators is visible when it is not raised.
	Administrators []string `json:"administrators"`
	MaxAdmins      int      `json:"max_admins"`
	// Checks names every check that ran. A check absent from Findings passed;
	// a check absent from here was not made — the difference between "clean"
	// and "not looked at".
	Checks   []string         `json:"checks"`
	Findings []HygieneFinding `json:"findings"`
	// NotJudged counts what a check deliberately left out, by check id.
	NotJudged map[string]int `json:"not_judged"`
}

// HygieneChecks is every check FindHygiene makes, in the order it reports.
var HygieneChecks = []string{
	"dormant_administrator",
	"disabled_administrator",
	"administrator_without_second_factor",
	"second_factor_not_required",
	"too_many_administrators",
	"administrator_token_never_expires",
	"shared_administrator_key_in_use",
	"dormant_agent_key",
	"workload_binding_unpinned",
}

// WorkloadSubjectUnpinned reports whether an application's bound OIDC subject
// (Phase 303) is GitHub's subject for a pull-request run —
// `repo:ORG/REPO:pull_request` — which names a repository and no branch, tag
// or environment. Every pull-request workflow in that repository presents it,
// so the application's secrets are as protected as the right to open a pull
// request. BeyondTrust Identity Security Insights 26.05 raises the same
// finding against cloud OIDC trusts that pin a repository but not a branch.
// Subjects of other issuers (a Kubernetes service account, a GUID) are never
// judged: they carry no such field.
func WorkloadSubjectUnpinned(sub string) bool {
	fields := strings.Split(sub, ":")
	if len(fields) < 3 || fields[0] != "repo" {
		return false
	}
	return slices.Contains(fields[2:], "pull_request") &&
		!slices.Contains(fields[2:], "ref") && !slices.Contains(fields[2:], "environment")
}

// FindHygiene runs every check. It is a pure function of its input.
func FindHygiene(in HygieneInput) Hygiene {
	maxAdmins := in.MaxAdmins
	if maxAdmins <= 0 {
		maxAdmins = DefaultMaxAdmins
	}
	out := Hygiene{
		Since: in.Since.UTC(), Until: in.Until.UTC(), MaxAdmins: maxAdmins,
		Administrators: []string{}, Checks: append([]string(nil), HygieneChecks...),
		Findings: []HygieneFinding{}, NotJudged: map[string]int{},
	}

	used := map[string]int{}
	for actor, n := range in.Activity {
		used[actor] = n
	}
	for _, e := range in.Events {
		if isSignIn(e) && !e.TS.Before(in.Since) && e.TS.Before(in.Until) {
			used[e.Actor]++
		}
	}
	bootstrapUses := used[BootstrapActor]

	var dormant, disabled, noFactor, noExpiry []string
	for _, a := range in.Admins {
		u := a.User
		if !u.Active {
			disabled = append(disabled, u.Username)
			continue
		}
		out.Administrators = append(out.Administrators, u.Username)
		switch {
		case u.CreatedAt.After(in.Since):
			// Created inside the window: it has not had the window's length
			// to be used.
			out.NotJudged["dormant_administrator"]++
		case used[u.Username] == 0:
			dormant = append(dormant, u.Username)
		}
		switch {
		case u.ExternalID != "":
			// Provisioned from a directory: its second factor is the identity
			// provider's, which this report cannot see and must not guess.
			out.NotJudged["administrator_without_second_factor"]++
		case !a.HasSecondFactor:
			noFactor = append(noFactor, u.Username)
		}
		if u.TokenHash != "" && u.TokenExpiresAt == nil {
			noExpiry = append(noExpiry, u.Username)
		}
	}
	sort.Strings(out.Administrators)

	add := func(f HygieneFinding) {
		sort.Strings(f.Subjects)
		out.Findings = append(out.Findings, f)
	}
	days := int(in.Until.Sub(in.Since).Hours() / 24)

	if len(dormant) > 0 {
		add(HygieneFinding{
			ID: "dormant_administrator", Theme: ThemeHygiene, Severity: "high",
			Title:    "Administrators nobody is using",
			Subjects: dormant,
			Detail: fmt.Sprintf("%d active account(s) that can manage users left no audit row of their own in the last %d days: no sign-in, no session, no change, no audited read. "+
				"An unused administrator is a credential with nobody watching it. Failed logins under the name do not count as use — they are somebody else trying it.", len(dormant), days),
			Remediation: []string{
				"Ask the owner of each account whether they still need it.",
				"Lower the role of the ones that only read (menu 8, option 2), and delete or lock the ones nobody claims (menu 8, option 4 or 6).",
				"For automation that needs the API, mint a token with an expiry on a role that holds only what it calls.",
				"Verify: run this report again; `dormant_administrator` is gone or lists only accounts you have decided to keep.",
			},
		})
	}
	if len(disabled) > 0 {
		add(HygieneFinding{
			ID: "disabled_administrator", Theme: ThemeHygiene, Severity: "medium",
			Title:    "Disabled accounts that still hold an administrator role",
			Subjects: disabled,
			Detail:   fmt.Sprintf("%d deactivated account(s) keep a role or profile that can manage users. Nothing can sign in as them today, and re-activating one — from the console, or by the directory through SCIM — restores everything it had, with no decision about the role being made.", len(disabled)),
			Remediation: []string{
				"For each, decide whether the person is coming back.",
				"If not, delete the account (menu 8, option 4). If they are, lower the role now (menu 8, option 2) and raise it again when they return, on purpose.",
				"Verify: run this report again; `disabled_administrator` is gone.",
			},
		})
	}
	if len(noFactor) > 0 {
		add(HygieneFinding{
			ID: "administrator_without_second_factor", Theme: ThemeMisconfiguration, Severity: "high",
			Title:    "Administrators with no second factor",
			Subjects: noFactor,
			Detail:   fmt.Sprintf("%d active administrator(s) have neither a confirmed TOTP enrollment nor a registered security key, so their token alone is the console. Accounts provisioned from a directory are not judged (see not_judged): their second factor is the identity provider's.", len(noFactor)),
			Remediation: []string{
				"Have each one enroll: menu 9 (TOTP or a security key), signed in as themselves.",
				"Set `PAM_MFA_REQUIRED=true` so an account without a factor gets an enrollment-only session instead of the console.",
				"Verify: run this report again; `administrator_without_second_factor` is gone.",
			},
		})
	}
	if !in.MFARequired {
		add(HygieneFinding{
			ID: "second_factor_not_required", Theme: ThemeMisconfiguration, Severity: "medium",
			Title:    "The console does not require a second factor",
			Subjects: []string{"PAM_MFA_REQUIRED"},
			Detail:   "`PAM_MFA_REQUIRED` is off: an account that has not enrolled a second factor signs in with its password or token alone, administrators included. Enrolled accounts are still asked for theirs.",
			Remediation: []string{
				"Make sure every administrator has enrolled first (the finding above), or they will be held at enrollment on their next sign-in.",
				"Set `PAM_MFA_REQUIRED=true` and restart, or change it in System configuration (menu 13).",
				"Verify: this finding is gone, and signing in as an account with no factor leads to enrollment and nowhere else.",
			},
		})
	}
	if n := len(out.Administrators); n > maxAdmins {
		add(HygieneFinding{
			ID: "too_many_administrators", Theme: ThemeExcessiveAccess, Severity: "medium",
			Title:    "More administrators than the limit",
			Subjects: append([]string(nil), out.Administrators...),
			Detail:   fmt.Sprintf("%d active accounts can manage users; the limit for this report is %d. Each one can mint another, reveal any secret and change any policy, so each one is a way in to all of it.", n, maxAdmins),
			Remediation: []string{
				"For each administrator, name the task that needs `manage_users`. Reviewing access, approving requests and reading the audit trail do not: the auditor and approver roles, or a permission profile (menu 12), cover them.",
				"Lower the role of everyone whose task does not (menu 8, option 2).",
				"If the number is right for your organisation, pass the limit you have decided on (`?max_admins=`) so the report says so.",
				"Verify: run this report again; `too_many_administrators` is gone.",
			},
		})
	}
	if len(noExpiry) > 0 {
		add(HygieneFinding{
			ID: "administrator_token_never_expires", Theme: ThemeHygiene, Severity: "medium",
			Title:    "Administrator tokens with no expiry",
			Subjects: noExpiry,
			Detail:   fmt.Sprintf("%d active administrator(s) hold a token that never expires. A leaked one works until somebody notices.", len(noExpiry)),
			Remediation: []string{
				"Rotate each token with a lifetime (menu 8, option 8, or `POST /api/users/{id}/token` with `token_ttl_hours`). Rotating ends the account's sessions.",
				"Set `PAM_USER_TOKEN_TTL_HOURS` so new tokens expire by default.",
				"Verify: run this report again; `administrator_token_never_expires` is gone.",
			},
		})
	}
	if bootstrapUses > 0 {
		add(HygieneFinding{
			ID: "shared_administrator_key_in_use", Theme: ThemeHygiene, Severity: "medium",
			Title:    "The bootstrap key is being used for day-to-day work",
			Subjects: []string{BootstrapActor},
			Detail:   fmt.Sprintf("`%s` wrote %d audit row(s) in the last %d days (reading this report with the bootstrap key is one). The bootstrap `PAM_API_KEY` is one shared secret with every capability and no person behind it: the audit trail can say that it acted, never who.", BootstrapActor, bootstrapUses, days),
			Remediation: []string{
				"Give each person who uses it an account of their own (menu 8) with the role they need.",
				"Keep the bootstrap key for installation and recovery, stored where the break-glass key is.",
				"Rotate `PAM_API_KEY` once nobody depends on it, so the copies in shell histories and scripts stop working.",
				"Verify: run this report again after a full window, signed in as yourself; `shared_administrator_key_in_use` is gone.",
			},
		})
	}

	var idle []string
	for _, k := range in.AgentKeys {
		switch {
		case k.Disabled, k.ExpiresAt != nil && !k.ExpiresAt.After(in.Until):
			// Already unable to authenticate: nothing left behind.
		case k.CreatedAt.After(in.Since):
			out.NotJudged["dormant_agent_key"]++
		case k.LastUsedAt == nil || k.LastUsedAt.Before(in.Since):
			idle = append(idle, k.Name)
		}
	}
	var unpinned []string
	for _, a := range in.Apps {
		if !a.Disabled && WorkloadSubjectUnpinned(a.OIDCSubject) {
			unpinned = append(unpinned, a.Name)
		}
	}
	if len(idle) > 0 {
		add(HygieneFinding{
			ID: "dormant_agent_key", Theme: ThemeHygiene, Severity: "medium",
			Title:    "AI-agent keys nobody is using",
			Subjects: idle,
			Detail:   fmt.Sprintf("%d enabled agent key(s) have not authenticated a broker call in the last %d days, or ever. A key for an agent that no longer runs still authenticates whoever finds it.", len(idle), days),
			Remediation: []string{
				"Ask each key's owner whether the agent still runs.",
				"Revoke the ones that do not (menu 26, option 4); suspend the ones in doubt (option 5), which is reversible.",
				"Mint replacements with an expiry, so the next forgotten key ends by itself.",
				"Verify: run this report again; `dormant_agent_key` is gone.",
			},
		})
	}
	if len(unpinned) > 0 {
		add(HygieneFinding{
			ID: "workload_binding_unpinned", Theme: ThemeMisconfiguration, Severity: "high",
			Title:    "Applications any pull request can authenticate as",
			Subjects: unpinned,
			Detail: fmt.Sprintf("%d application(s) are bound to a GitHub pull-request subject (`repo:ORG/REPO:pull_request`), which names no branch, tag or environment. "+
				"Every pull-request workflow in that repository presents it, so these applications' secrets are open to anyone who can open a pull request there.", len(unpinned)),
			Remediation: []string{
				"Decide which workflow genuinely needs the secrets — usually a deployment from a protected branch, not a pull-request check.",
				"Create an application bound to that workflow's subject (menu 15): `repo:ORG/REPO:ref:refs/heads/main`, or `repo:ORG/REPO:environment:NAME` for a GitHub environment with required reviewers.",
				"Grant it the same credentials, then revoke the pull-request-bound application (menu 15, option 4).",
				"Verify: run this report again; `workload_binding_unpinned` is gone.",
			},
		})
	}
	return out
}
