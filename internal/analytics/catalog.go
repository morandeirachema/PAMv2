package analytics

import "strings"

// The signal catalog (Phase 305): what each signal the engine can raise IS,
// which adversary technique it is evidence of, which control it answers to,
// and what an operator does next.
//
// Until this file a signal was a name and a number — `vault_sweep=45` — and
// everything else lived in the admin guide. That is fine for the person who
// wrote the engine and useless for the person paged by it at 03:00, and it
// left the SIEM with a finding it could not file under a technique.
//
// Three rules keep this honest:
//
//   - It is reference data, not scoring. Nothing here changes a point.
//   - Every signal has exactly ONE theme and ONE primary technique. A signal
//     that seemed to need two was really two signals, or one whose meaning
//     had not been decided. Secondary techniques would be a place to hide
//     that.
//   - A mapping says what the signal is EVIDENCE OF, never that the technique
//     occurred. `off_hours` maps to Valid Accounts because a stolen account
//     used at night looks like this — and so does an on-call engineer.
//
// TestEverySignalIsInTheCatalog fails when the engine gains a signal this
// file does not describe, or keeps describing one the engine dropped.

// Theme is the one-word answer to "what kind of problem is this?", after the
// classification BeyondTrust's Identity Security Insights 26.10.1 gives its
// detections. Only the themes a behavioural engine over an audit trail can
// honestly raise are used: Hygiene and Misconfiguration are findings about
// how a system is SET UP, and those are the hygiene report's, not a signal's.
type Theme string

const (
	// ThemeRiskyBehavior: an authenticated actor doing something permitted
	// but unusual. Most often innocent; worth one look.
	ThemeRiskyBehavior Theme = "risky_behavior"
	// ThemeIndicatorOfAttack: the shape of an attack in progress — somebody is
	// trying something, whether or not it is working.
	ThemeIndicatorOfAttack Theme = "indicator_of_attack"
	// ThemeIndicatorOfCompromise: evidence that something has ALREADY been
	// altered or taken.
	ThemeIndicatorOfCompromise Theme = "indicator_of_compromise"
)

// AttackVersion is the MITRE ATT&CK (Enterprise) release the mappings below
// were written against. The seven techniques used are long-standing parent
// techniques; the version is stated so a SIEM is not left to guess.
const AttackVersion = "17"

// Technique is one MITRE ATT&CK (Enterprise) technique with ONE of its
// tactics — the one that fits how a PAM sees it.
type Technique struct {
	ID        string `json:"id"`        // e.g. "T1110"
	Name      string `json:"name"`      // e.g. "Brute Force"
	TacticID  string `json:"tactic_id"` // e.g. "TA0006"
	Tactic    string `json:"tactic"`    // e.g. "Credential Access"
	Reference string `json:"reference"` // the technique's page
}

// SignalInfo describes one signal.
type SignalInfo struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	Theme Theme  `json:"theme"`
	// Attack is the technique this signal is evidence of.
	Attack Technique `json:"attack"`
	// NIST lists the NIST SP 800-53 Rev. 5 controls the signal supports.
	NIST []string `json:"nist_800_53"`
	// Meaning is what raised it, in one or two sentences, including the
	// innocent explanation where there is a common one.
	Meaning string `json:"meaning"`
	// Remediation is what to do, in order. The LAST step is always how to
	// verify that the steps before it worked.
	Remediation []string `json:"remediation"`
	// ResponseEligible is whether the signal may drive an automated response
	// (see responseExcludedSignals).
	ResponseEligible bool `json:"response_eligible"`
}

func technique(id, name, tacticID, tactic string) Technique {
	return Technique{ID: id, Name: name, TacticID: tacticID, Tactic: tactic,
		Reference: "https://attack.mitre.org/techniques/" + id + "/"}
}

var (
	techValidAccounts  = technique("T1078", "Valid Accounts", "TA0004", "Privilege Escalation")
	techBruteForce     = technique("T1110", "Brute Force", "TA0006", "Credential Access")
	techCommandInterp  = technique("T1059", "Command and Scripting Interpreter", "TA0002", "Execution")
	techDataManip      = technique("T1565", "Data Manipulation", "TA0040", "Impact")
	techRemoteServices = technique("T1021", "Remote Services", "TA0008", "Lateral Movement")
	techPasswordStores = technique("T1555", "Credentials from Password Stores", "TA0006", "Credential Access")
	techCreateAccount  = technique("T1136", "Create Account", "TA0003", "Persistence")
	techEndpointDoS    = technique("T1499", "Endpoint Denial of Service", "TA0040", "Impact")
	techUnsecuredCreds = technique("T1552", "Unsecured Credentials", "TA0006", "Credential Access")
	techDiscovery      = technique("T1046", "Network Service Discovery", "TA0007", "Discovery")
)

// catalog is in the order the engine adds signals to a finding.
var catalog = []SignalInfo{
	{
		Name: "break_glass", Title: "Break-glass access", Theme: ThemeRiskyBehavior,
		Attack: techValidAccounts, NIST: []string{"AC-2", "AC-6", "AU-6"},
		Meaning: "The emergency key was used to sign in or to unseal. It is the one identity that bypasses approvals, so every use is surfaced — a real emergency and a stolen key look the same from here.",
		Remediation: []string{
			"Find who used it and why: the audit trail (menu 10), filtered to `breakglass`, shows each use with its source address.",
			"If nobody on call claims it, treat the key as stolen: generate a new one, hash it with `pam-server -hashkey`, set `PAM_BREAK_GLASS_KEY_HASH` and restart.",
			"Review what the break-glass actor did in the window: the same audit filter, and the recordings (menu 19) of any session it opened.",
			"Rotate every credential it revealed or connected with (menu 6).",
			"Verify: an attempt with the old key is refused, and the next scoring window shows no `break_glass` signal.",
		},
		ResponseEligible: true,
	},
	{
		Name: "command_blocked", Title: "Privileged attempt refused by policy", Theme: ThemeRiskyBehavior,
		Attack: techCommandInterp, NIST: []string{"AC-6", "CM-7", "SI-4"},
		Meaning: "An authenticated actor's command, tool call, forward, transfer or agent admission was refused by a policy. One refusal is a typo or a learning curve; a run of them is somebody feeling for the edge of what is allowed.",
		Remediation: []string{
			"Read what was attempted: the audit trail (menu 10) filtered to the actor shows each refusal with the command or tool and the rule that matched.",
			"Decide whether the attempts are the actor's job. If they are, the policy is wrong for them: adjust the deny list (`PAM_COMMAND_DENY_FILE`), the restriction rule (menu 35) or the agent's policy, on purpose and in review.",
			"If they are not, end the actor's sessions (menu 4) and lock the account (menu 8, option 6) or suspend the agent in the agent broker's console (menu 43) while you ask.",
			"Verify: the actor's next window shows no `command_blocked` signal, or shows only refusals you have decided are acceptable.",
		},
		ResponseEligible: true,
	},
	{
		Name: "auth_failure", Title: "Failed authentication or denied access", Theme: ThemeIndicatorOfAttack,
		Attack: techBruteForce, NIST: []string{"AC-7", "IA-5", "SI-4"},
		Meaning: "Logins failed, or access was denied, under this name. A failed login records the name that was PRESENTED, so this is evidence that somebody is attacking the account — not that its owner did anything. That is why it never drives an automated response.",
		Remediation: []string{
			"Look at where the failures come from: the audit trail (menu 10) filtered to the actor shows the source address of each one.",
			"If the addresses are not the owner's, the account is being guessed at: confirm it has a second factor enrolled (menu 9, by the owner) and consider an `ip_allowlist` on the user.",
			"If the owner is locked out as a side effect, unlock them (menu 8, option 7) once the source is blocked upstream.",
			"If any failure is followed by a SUCCESS from the same address, treat the account as compromised: rotate its token (menu 8, option 8), which also ends its sessions.",
			"Verify: no further failures from those addresses in the next window, and no successful login from them at all.",
		},
		ResponseEligible: false,
	},
	{
		Name: "off_hours", Title: "Privileged activity outside business hours", Theme: ThemeRiskyBehavior,
		Attack: techValidAccounts, NIST: []string{"AC-2(12)", "AU-6"},
		Meaning: "Sessions or privileged commands were run outside the configured business hours or at a weekend. On-call work looks exactly like this; so does a stolen account used while its owner sleeps.",
		Remediation: []string{
			"Check it against the on-call rota or a change ticket for that time.",
			"If it is unexplained, replay what was done: recordings (menu 19), option 6 for a summary first.",
			"If the hours themselves are wrong for your team, correct `PAM_ANALYTICS_BUSINESS_START`, `PAM_ANALYTICS_BUSINESS_END` and `PAM_ANALYTICS_TIMEZONE` rather than learning to ignore the signal.",
			"Verify: the actor confirms the work, or the account's token is rotated (menu 8, option 8) and the next window is clean.",
		},
		ResponseEligible: true,
	},
	{
		Name: "decrypt_failure", Title: "A vaulted secret failed to decrypt", Theme: ThemeIndicatorOfCompromise,
		Attack: techDataManip, NIST: []string{"SC-28", "SI-7", "SC-12"},
		Meaning: "A stored secret could not be decrypted when the actor tried to use it: the ciphertext, or the row it is bound to, is not what was written. The innocent cause is a key-encryption key that changed without `-rotate-kek`; the other cause is somebody editing the database.",
		Remediation: []string{
			"Find which credential: the audit trail (menu 10) filtered to `credential.decrypt_failed` names it.",
			"Check whether the key-encryption key changed: compare `PAM_MASTER_KEY` / the `PAM_KEK_*` settings with the last deployment. If it did, restore the old key and migrate properly with `pam-server -rotate-kek`.",
			"If the key did not change, the stored value did. Compare the row with the last backup (docs/BACKUP-AND-RESTORE.md) and review database access for the period.",
			"Give the credential a secret the vault can read again: rotate it (menu 6) — with a reconcile account if the stored secret is unreadable — or add it again (menu 2, F6).",
			"Verify: a connection through the proxy with that credential succeeds, and the next window shows no `decrypt_failure`.",
		},
		ResponseEligible: true,
	},
	{
		Name: "high_velocity", Title: "Unusually many sessions in one window", Theme: ThemeRiskyBehavior,
		Attack: techRemoteServices, NIST: []string{"AC-2(12)", "SI-4"},
		Meaning: "The actor opened more sessions or ran more privileged calls in the window than the velocity limit. A maintenance run across a fleet does this; so does something walking from host to host.",
		Remediation: []string{
			"See which targets: the audit trail (menu 10) filtered to the actor and `session.start`.",
			"If it is a planned fleet operation, nothing is wrong. If it recurs, that work belongs to an automation identity, not a person.",
			"If it is not planned, end the actor's live sessions (menu 4, option 4) and revoke their logins (menu 25) while you ask.",
			"Verify: the actor's session count in the next window is back under the limit.",
		},
		ResponseEligible: true,
	},
	{
		Name: "new_target", Title: "First access to a target", Theme: ThemeRiskyBehavior,
		Attack: techRemoteServices, NIST: []string{"AC-2(12)", "AC-6"},
		Meaning: "The actor connected to a target they had never used in the baseline period. People are given new systems every week, so this nudges rather than accuses; several at once is the shape of exploration.",
		Remediation: []string{
			"Check that the access is meant: what the actor can reach, and through which grant or safe, is on the access review (menu 31).",
			"If the grant is broader than the job, narrow it — remove the grant or the safe membership — rather than relying on the signal.",
			"If the access is not meant at all, end the sessions (menu 4) and replay them (menu 19).",
			"Verify: the access review shows only what the actor should reach.",
		},
		ResponseEligible: true,
	},
	{
		Name: "peer_outlier", Title: "Far more activity than peers", Theme: ThemeRiskyBehavior,
		Attack: techValidAccounts, NIST: []string{"AC-2(12)", "AU-6"},
		Meaning: "The actor's activity in the window is several times the median of comparable actors — people against people, agents against agents. It is one fact about volume and says nothing about intent.",
		Remediation: []string{
			"Compare with what the actor normally does: connection statistics (menu 36) over a longer period.",
			"Ask whether the volume has a reason — a migration, an incident, a new automation.",
			"If an AI agent is the outlier, check its recent tool calls and its budget in the agent broker's console (menu 43), and suspend it there if the calls are not its task.",
			"Verify: the volume is explained, or it returns to the peer range in the following windows.",
		},
		ResponseEligible: true,
	},
	{
		Name: "vault_sweep", Title: "Many different secrets taken out of the vault", Theme: ThemeIndicatorOfAttack,
		Attack: techPasswordStores, NIST: []string{"AC-6", "IA-5", "AU-6"},
		Meaning: "The actor revealed, checked out or took the one-time code of more DISTINCT credentials in the window than the sweep limit. Reading one password many times does not count. This is what emptying a vault looks like, and also what a migration looks like.",
		Remediation: []string{
			"List what left: the audit trail (menu 10) filtered to the actor and `credential.reveal` / `credential.checkout` / `credential.totp` names each credential.",
			"If it is not a planned migration, revoke the actor's logins (menu 25) and lock the account (menu 8, option 6).",
			"Rotate every credential on that list (menu 6): a revealed secret is known until it is changed. A one-time code expired within a minute; for those, check what the account it protects did at that moment.",
			"Decide whether reveal should exist at all for this role: `PAM_REVEAL_DISABLED`, approvals and DoubleLock are the controls that stop a sweep; this signal only reports one.",
			"Verify: each listed credential shows a rotation after the reveal, and the next window has no `vault_sweep`.",
		},
		ResponseEligible: true,
	},
	{
		Name: "access_minting", Title: "Standing access created for many identities", Theme: ThemeIndicatorOfAttack,
		Attack: techCreateAccount, NIST: []string{"AC-2", "IA-4", "IA-5"},
		Meaning: "The actor issued credentials to more distinct identities in the window than the mint limit: new users, rotated tokens, agent keys, workload identities, applications, SCIM keys, endpoint agents, vendor logins. Each one still works after the actor's own access is taken away, which is why an intruder makes them first. Onboarding by hand looks the same.",
		Remediation: []string{
			"List what was created: the audit trail (menu 10) filtered to the actor shows each `user.create`, `user.token_rotate`, `agent.create`, `agent.identity_register`, `app.create`, `scim.key_create`, `endpoint_agent.create` and `vendor.create`.",
			"Check each against a request you can point to — a joiner, a new pipeline, a ticket.",
			"Revoke whatever has none: users (menu 8), AI-agent keys (the agent broker's console, menu 43), applications (menu 15), SCIM keys (menu 29), endpoint agents (menu 28, option 4), vendor logins (menu 22, option 4).",
			"If the actor's own session is in doubt, revoke their logins (menu 25) and rotate their token (menu 8, option 8) AFTER the list is made — the identities they minted do not go with them.",
			"Verify: every identity created in the window is either accounted for or gone, and the next window has no `access_minting`.",
		},
		ResponseEligible: true,
	},
	// The agent broker's signals (PAMv2's Phase 13), raised for an AI agent.
	{
		Name: "agent_limits", Title: "An AI agent ran into its rate or budget", Theme: ThemeRiskyBehavior,
		Attack: techEndpointDoS, NIST: []string{"SC-5", "SI-4"},
		Meaning: "The agent was refused for calling faster than its rate (`agent.rate_limited`) or past its daily budget (`agent.budget_exhausted`). A runaway loop or a task larger than planned looks the same as an agent being driven to do as much as it can.",
		Remediation: []string{
			"See what the agent was doing: its runs in the agent broker's console (menu 43, then Display Agent Runs).",
			"If the volume was the task's, raise the agent's limits deliberately (`PAM_AGENT_RATE_PER_MIN`, `PAM_AGENT_BUDGET_PER_DAY`); if it was not, suspend the agent there and ask its owner.",
			"Verify: the next window has no `agent_limits` for the agent.",
		},
		ResponseEligible: true,
	},
	{
		Name: "result_redacted", Title: "A secret reached an AI agent's tool result", Theme: ThemeIndicatorOfCompromise,
		Attack: techUnsecuredCreds, NIST: []string{"SC-28", "SI-4", "AC-4"},
		Meaning: "A tool's answer to the agent held a value shaped like a secret (a private key, a password assignment, a token), which the agent broker removed before the agent saw it (`broker.result.redacted`). A query that reads a configuration file does this innocently; an agent that keeps asking for such files is looking for credentials.",
		Remediation: []string{
			"Find the calls: the agent broker's audit trail (menu 43, then Display Audit Trail) filtered to the agent and `broker.result.redacted`.",
			"Rotate any credential the redacted values could have been (menu 6): it sat where a tool could read it.",
			"Narrow the agent's grants or the policy rule that allowed the call.",
			"Verify: the next window has no `result_redacted` for the agent.",
		},
		ResponseEligible: true,
	},
	{
		Name: "first_use", Title: "An AI agent used a target or tool for the first time", Theme: ThemeRiskyBehavior,
		Attack: techDiscovery, NIST: []string{"AC-6", "SI-4"},
		Meaning: "Past its learning period, the agent called a tool on a target it had never used it on (`agent.first_use`). Drift, not misbehaviour: a new task does this. An agent widening its reach call by call is how a compromised one explores.",
		Remediation: []string{
			"Check the first uses against what the agent is for: its purpose and its runs in the agent broker's console (menu 43).",
			"Take away the grants a task no longer needs, so drift cannot reach them.",
			"Verify: the next window has no unexpected `first_use` for the agent.",
		},
		ResponseEligible: true,
	},
	{
		Name: "tool_failed", Title: "An AI agent's calls failed", Theme: ThemeRiskyBehavior,
		Attack: techCommandInterp, NIST: []string{"SI-4", "AU-6"},
		Meaning: "Brokered calls the agent made failed (`broker.tool_call.failed`): the target refused, the command exited badly, the connection broke. Mostly noise; many in a short time are an agent trying things until one works.",
		Remediation: []string{
			"Look at the failures: the agent's runs in the agent broker's console (menu 43, then Display Agent Runs).",
			"Fix what is broken on the target side, or tell the agent's owner its task is failing.",
			"Verify: the next window has no `tool_failed` for the agent.",
		},
		ResponseEligible: true,
	},
}

var catalogByName = func() map[string]SignalInfo {
	m := make(map[string]SignalInfo, len(catalog))
	for _, s := range catalog {
		m[s.Name] = s
	}
	return m
}()

// Catalog returns every signal the engine can raise, in the order it adds
// them to a finding. The slice is a copy; the entries share their step lists.
func Catalog() []SignalInfo {
	return append([]SignalInfo(nil), catalog...)
}

// Describe returns the catalog entry for one signal name.
func Describe(name string) (SignalInfo, bool) {
	s, ok := catalogByName[name]
	return s, ok
}

// TechniquesOf returns the distinct techniques behind a signal summary as
// Finding.SignalSummary writes it ("name=points,name=points"), in the
// summary's order. Names it does not know are skipped: a summary written by
// a newer or older build must not invent a technique.
func TechniquesOf(summary string) []Technique {
	var out []Technique
	seen := map[string]bool{}
	for _, part := range strings.Split(summary, ",") {
		name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
		info, ok := Describe(name)
		if !ok || seen[info.Attack.ID] {
			continue
		}
		seen[info.Attack.ID] = true
		out = append(out, info.Attack)
	}
	return out
}
