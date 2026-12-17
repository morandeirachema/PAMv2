// Package analytics is PAMv1's privileged threat-analytics engine: a behavioral
// risk scorer over the audit trail (the CyberArk PTA / Wallix analytics gap).
// It is deliberately deterministic and explainable — every point of an actor's
// risk score traces back to a named signal (break-glass use, blocked commands,
// authentication-failure bursts, off-hours activity, decryption failures,
// session velocity) — rather than an opaque ML model, so a reviewer can defend
// each finding. The API surfaces the scores and a background worker alerts on
// and optionally responds to high-risk actors.
package analytics

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// Risk levels, from an actor's total score via the Config thresholds.
const (
	LevelLow      = "low"
	LevelMedium   = "medium"
	LevelHigh     = "high"
	LevelCritical = "critical"
)

// Weights assigns a per-occurrence point value to each behavioral signal. Each
// signal's total contribution is capped (see PerSignalCap) so one noisy category
// cannot alone peg an actor to critical.
type Weights struct {
	BreakGlass     int // any break-glass access/unseal — inherently elevated
	CommandBlocked int // a command the guard refused (attempted dangerous action)
	AuthFailure    int // failed auth / denied authz / denied session (probing)
	OffHours       int // sensitive action outside business hours / on a weekend
	DecryptFailure int // a credential decrypt failed (tampering / AAD mismatch)
	VelocityOver   int // per session past the velocity threshold (burst of access)
	// NewTarget scores access to a target this actor has never used before,
	// judged against a Baseline. Nothing about such an event looks wrong on its
	// own, which is exactly why it needs history to see (Phase 86).
	NewTarget int
	// PeerOutlier scores an actor whose activity is far above their peers' in
	// the same window. Volume only means something relative to a peer group.
	PeerOutlier int
	// VaultSweep scores each DISTINCT credential, past the sweep limit, whose
	// secret was delivered to the actor as data in the window (Phase 293). It
	// is the one signal about what left the vault rather than what was done
	// through it.
	VaultSweep int
	// AccessMinting scores each DISTINCT identity, past the mint limit, that
	// the actor gave a credential of its own in the window (Phase 304): a new
	// user token, a rotated one, an agent key, an application, a SCIM key, a
	// registered workload identity, an endpoint agent's key or a vendor login
	// (Phase 308). It is the one signal about access that
	// will still be there after the actor's own has been taken away.
	AccessMinting int
	// The agent broker's own signals (PAMv2's Phase 13, where its scorer,
	// internal/agents/risk, gave way to this engine): AgentLimits for each
	// rate or budget refusal, ResultRedacted for each tool result that held a
	// secret-shaped value, FirstUse for each first use of a target or tool
	// past an agent's learning period, ToolFailed for each brokered call that
	// failed.
	AgentLimits    int
	ResultRedacted int
	FirstUse       int
	ToolFailed     int
}

// Config tunes the scorer: signal weights, per-signal caps, level thresholds,
// business hours and the session-velocity threshold.
type Config struct {
	Weights       Weights
	PerSignalCap  int // max points any single signal category may contribute
	MediumScore   int // total score at/above which an actor is "medium"
	HighScore     int // …"high"
	CriticalScore int // …"critical"
	BusinessStart int // first business hour, inclusive [0,23]
	BusinessEnd   int // first non-business hour, exclusive [1,24]
	VelocityLimit int // sessions within the window before velocity counts as risk
	// SweepLimit is how many distinct credentials an actor may have delivered
	// to them — revealed or checked out — in one window before each further
	// one scores as a vault sweep. Zero means the default; a NEGATIVE value
	// turns the signal off, which zero cannot do without making "unset" and
	// "off" the same thing.
	SweepLimit int
	// MintLimit is how many distinct identities an actor may issue a
	// credential to in one window before each further one scores as
	// access_minting. Zero means the default (3); a negative value turns the
	// signal off, for the same reason SweepLimit's does.
	MintLimit int
	// PeerFactor is how many times the peer MEDIAN an actor's activity must
	// exceed to count as an outlier. The median, not the mean: the mean is
	// dragged up by the very outlier being looked for.
	PeerFactor int
	// PeerMinActors is the smallest peer group worth comparing against, applied
	// to each actor class separately. Below it the signal is skipped rather than
	// guessed — two people are not a distribution, and neither are two agents.
	PeerMinActors int
	// Location is the timezone the business hours are interpreted in. Audit
	// timestamps are stored in UTC, so an operator whose business hours are local
	// must set this (e.g. "America/New_York"); nil defaults to UTC.
	Location *time.Location
}

// DefaultConfig returns sensible defaults: business hours 07:00–20:00 Mon–Fri,
// break-glass and blocked commands weigh heaviest, medium/high/critical at
// 25/50/80 points. A single break-glass access alone reaches "high" (it is the
// emergency path and should always surface); two reach "critical".
func DefaultConfig() Config {
	return Config{
		Weights: Weights{
			BreakGlass:     50,
			CommandBlocked: 25,
			AuthFailure:    8,
			OffHours:       5,
			DecryptFailure: 15,
			VelocityOver:   4,
			// Modest on purpose. A first visit to a new target is INTERESTING,
			// not damning — people are onboarded onto systems every week — so it
			// nudges an actor toward review rather than tripping a response on
			// its own. Ten new targets in one window is a different story, and
			// the per-signal cap still bounds it.
			NewTarget: 6,
			// Being well above your peers is one fact, not a verdict; it earns
			// medium alongside anything else, and nothing alone.
			PeerOutlier: 20,
			// Fifteen a credential past the limit: with the default limit of
			// five, the seventh distinct secret in a window reaches medium, the
			// ninth high and the eleventh critical. One reveal too many is a
			// busy afternoon; six too many is somebody emptying the vault.
			VaultSweep: 15,
			// Ten an identity past the limit: with the default limit of
			// three, the sixth identity keyed in a window reaches medium,
			// the eighth high and the eleventh critical. An onboarding
			// morning trips it, and should be looked at once; SCIM
			// provisioning does not (see mintingActions).
			AccessMinting: 10,
			// The agent broker's, on this engine's scale (its blocked
			// command, 5 there, is 25 here). A limit hit is pressure, a
			// redacted result a secret that reached a tool's answer, a first
			// use drift (as new_target is), a failure mostly noise.
			AgentLimits:    15,
			ResultRedacted: 20,
			FirstUse:       6,
			ToolFailed:     5,
		},
		PerSignalCap:  100,
		MediumScore:   25,
		HighScore:     50,
		CriticalScore: 80,
		PeerFactor:    3,
		PeerMinActors: 5,
		BusinessStart: 7,
		BusinessEnd:   20,
		VelocityLimit: 8,
		SweepLimit:    5,
		MintLimit:     3,
	}
}

// Signal is one named contributor to an actor's risk score.
type Signal struct {
	Name   string `json:"name"`
	Count  int    `json:"count"`
	Points int    `json:"points"`
	// Theme and Attack classify the signal (Phase 305): the kind of problem it
	// is, and the id of the MITRE ATT&CK technique it is evidence of. They
	// are copied from the catalog so a reader of one finding needs no second
	// request; the full entry, with its remediation steps, is Describe(Name).
	Theme  Theme  `json:"theme,omitempty"`
	Attack string `json:"attack,omitempty"`
}

// Finding is the aggregate risk assessment for one actor over the scored window.
type Finding struct {
	Actor string `json:"actor"`
	Score int    `json:"score"`
	Level string `json:"level"`
	// ResponseScore is Score with the signals EXCLUDED that an unauthenticated
	// party can attribute to a name they do not control (auth failures). It is
	// the score an automated response must be gated on, and it is usually equal
	// to Score — they differ only for an actor whose risk is inflated by failed
	// logins carrying their name.
	//
	// The reason is a real attack. A failed login records the PRESENTED username
	// as the actor, and anyone can present any username unauthenticated, so
	// "many auth failures for X" means "someone is attacking X", not "X is
	// misbehaving". Auto-responding on Level would let an attacker who knows a
	// username force that user's sessions to be revoked or killed by failing
	// login as them. Alerts still use Level — a human should be told X is being
	// brute-forced — but the response uses ResponseLevel, so the attack drives no
	// automated action against the victim.
	ResponseScore int    `json:"response_score"`
	ResponseLevel string `json:"response_level"`

	Signals []Signal  `json:"signals"`
	Events  int       `json:"events"`
	FirstTS time.Time `json:"first_ts"`
	LastTS  time.Time `json:"last_ts"`
}

// responseExcludedSignals are the signals an unauthenticated party can pin on a
// victim's name, so they must not drive an automated response. auth_failure is
// the only one: every other signal requires the actor to have authenticated and
// acted, which an attacker cannot do under someone else's name without first
// compromising them (in which case the response is warranted).
var responseExcludedSignals = map[string]bool{"auth_failure": true}

// SignalSummary renders the finding's signals as a compact "name=points" list
// for an audit detail or alert body.
func (f Finding) SignalSummary() string {
	parts := make([]string, 0, len(f.Signals))
	for _, s := range f.Signals {
		parts = append(parts, fmt.Sprintf("%s=%d", s.Name, s.Points))
	}
	return strings.Join(parts, ",")
}

// Engine scores audit events into per-actor risk findings.
type Engine struct {
	cfg Config
}

// New builds an Engine with cfg, filling any zero threshold/hours field from the
// defaults so a partially-specified config is still usable.
func New(cfg Config) *Engine {
	d := DefaultConfig()
	if cfg.PerSignalCap <= 0 {
		cfg.PerSignalCap = d.PerSignalCap
	}
	if cfg.MediumScore <= 0 {
		cfg.MediumScore = d.MediumScore
	}
	if cfg.HighScore <= 0 {
		cfg.HighScore = d.HighScore
	}
	if cfg.CriticalScore <= 0 {
		cfg.CriticalScore = d.CriticalScore
	}
	if cfg.BusinessEnd <= 0 || cfg.BusinessEnd > 24 {
		cfg.BusinessStart, cfg.BusinessEnd = d.BusinessStart, d.BusinessEnd
	}
	if cfg.VelocityLimit <= 0 {
		cfg.VelocityLimit = d.VelocityLimit
	}
	// Zero is "unset"; negative is "off" and is left alone (see Config).
	if cfg.SweepLimit == 0 {
		cfg.SweepLimit = d.SweepLimit
	}
	if cfg.MintLimit == 0 {
		cfg.MintLimit = d.MintLimit
	}
	// These two must be defaulted, not left zero. A zero PeerFactor makes the
	// outlier threshold `median * 0` = 0, and a zero PeerMinActors removes the
	// "is there even a peer group?" guard — so every actor in every window scores
	// as an outlier. A zero value that silently means "flag everything" is the
	// worst kind, because it looks like the feature working.
	if cfg.PeerFactor <= 0 {
		cfg.PeerFactor = d.PeerFactor
	}
	if cfg.PeerMinActors <= 0 {
		cfg.PeerMinActors = d.PeerMinActors
	}
	if cfg.Weights == (Weights{}) {
		cfg.Weights = d.Weights
	}
	if cfg.Location == nil {
		cfg.Location = time.UTC
	}
	return &Engine{cfg: cfg}
}

// signal action classification.
//
// Membership in these maps is the ONLY thing that makes an audit action visible
// to the scorer: an action in none of them contributes nothing, whatever it did.
// That is why the AI-agent broker's actions are listed here (Phase 161) — until
// they were, an agent could execute brokered privileged calls at any rate, at
// any hour, against targets it had never touched, and score exactly zero.
//
// The classifying switch in ScoreWithBaseline is FIRST-MATCH (`switch { case
// ... }` in Go runs the first case whose condition is true and then stops, like
// an if/elif chain in Python), so an action listed in two of these maps lands in
// whichever case comes first. Ordering there is part of the semantics.
var (
	breakGlassActions = map[string]bool{"breakglass.access": true, "breakglass.unseal": true}
	// cmdBlockedActions means "an already-authenticated actor's privileged
	// attempt was refused by policy". Besides the command guard it covers the
	// three ways the AI-agent broker says no: a tool call the policy denied, an
	// approval attempted by a human outside the rule's separation-of-duties
	// group, and a suspended/quarantined agent identity turned away when it tried
	// to authenticate.
	//
	// Those three belong here and deliberately NOT in authFailActions, even
	// though "refused" sounds like an authentication failure. auth_failure is the
	// one signal excluded from driving an automated response (see
	// responseExcludedSignals) because a failed login records the name that was
	// PRESENTED, so an unauthenticated stranger can pile risk onto a victim's
	// account and trigger a response against them. None of these three can be
	// forged that way: each requires the actor to have already proved who they
	// are — the agent presented a valid identity, the approver was logged in —
	// before the refusal was recorded. The actor really is the actor, so the
	// signal should be allowed to drive a response.
	cmdBlockedActions = map[string]bool{
		"command.blocked":          true,
		"broker.tool_call.denied":  true,
		"broker.approval.refused":  true,
		"agent.quarantine_refused": true,
		// The two admission refusals added after this map was written (Phases
		// 174 and 180). Both meet the criterion above exactly: the agent proved
		// who it was — an SVID verified against the trust domain — and was then
		// refused for not being enrolled, or for a workload its posture system
		// would not vouch for. An identity hammering the door in either state is
		// a behavioural signal, and it scored zero.
		"agent.not_enrolled":   true,
		"agent.posture_denied": true,
		// And the third (Phase 206), which meets the criterion more sharply than
		// either: to be refused here a caller had to present a token whose
		// signature, audience, expiry and trust domain all verified — it simply
		// could not prove it holds the key that token is bound to. A run of these
		// under one identity is the signature of a STOLEN token being spent, which
		// is precisely the behaviour worth scoring.
		"agent.pop_denied": true,
		// And five refusals that predate this map's last revision, found by the
		// OCSF coverage guard in Phase 185. Every one is an authenticated party
		// being told no — the criterion above — and every one scored zero:
		// a refused delegated-token mint, an `ssh -L` aimed at another host, a
		// refused Kubernetes operation, a WinRM command stopped by command
		// control, and a file transfer stopped by SFTP policy.
		//
		// **Operator-visible consequence**: a deployment where these refusals are
		// routine will see risk scores rise, because behaviour that was invisible
		// to the engine now counts. That is the intent — an operator repeatedly
		// refused a forward is exactly what the signal is for — but it is worth
		// knowing before `PAM_ANALYTICS_AUTO_KILL` acts on it.
		"broker.token.refused": true,
		"forward.refused":      true,
		"k8s.refused":          true,
		"winrm.refused":        true,
		"sftp.blocked":         true,
		// The agent broker's own refusals of an authenticated agent (PAMv2's
		// Phase 13): an http_call outside the target's allow list, and a
		// k8s_* call outside the grant's namespaces.
		"http.blocked": true,
		"k8s.blocked":  true,
	}
	// The agent broker's other signals (PAMv2's Phase 13), each counted by
	// itself: limits hit, results redacted, first uses, failed calls.
	agentSignalActions = map[string]string{
		"agent.rate_limited":      "agent_limits",
		"agent.budget_exhausted":  "agent_limits",
		"broker.result.redacted":  "result_redacted",
		"agent.first_use":         "first_use",
		"broker.tool_call.failed": "tool_failed",
	}
	// Deliberately NOT in the map above: `broker.approval.four_eyes_unverified`
	// (Phase 176). Nothing was blocked — the approval proceeded — so counting it
	// as a blocked command would inflate a signal that drives an automated
	// response. It is exported to the SIEM as a finding instead, which is the
	// surface where "a control could not be verified" belongs.
	authFailActions = map[string]bool{
		"proxy.auth_failed": true, "login.failed": true, "authz.denied": true,
		"session.denied": true, "access.denied": true, "db.session.denied": true,
		// A rejected bearer credential on the REST/broker/app-secrets surfaces
		// (Phase 37); attributed to "unknown", so it scores that pseudo-actor.
		"api.auth_failed": true,
	}
	decryptActions = map[string]bool{"credential.decrypt_failed": true}
	// sensitive "activity" actions that count toward off-hours and velocity.
	activityActions = map[string]bool{
		"session.start": true, "db.session.start": true, "session.cert_issued": true, "web.session.start": true,
		"ssh.exec": true, "winrm.run": true, "rdp.connect": true,
		// A brokered tool call that actually RAN is privileged work against a
		// target, the same as opening a session, so it feeds velocity, the peer
		// comparison and new-target novelty. Only the executed outcome counts:
		// a call that was denied, is still awaiting approval or failed did no
		// work, and counting it would let a rejected agent inflate its own
		// volume. Executed calls are exempt from off-hours — see offHoursExempt.
		"broker.tool_call.executed": true,
	}
	// secretDeliveryActions are the two ways a vaulted secret leaves PAMv1 AS
	// DATA to an authenticated person or agent: a reveal (the REST route, the
	// browser extension, and the broker's reveal_credential tool all audit this
	// one action) and a checkout. They feed vault_sweep and nothing else.
	//
	// Until Phase 293 neither was in any map here, so by the rule at the top of
	// this block they were invisible: an account could read every secret in the
	// vault inside one window and score zero. Sessions were counted, refusals
	// were counted — the act a PAM exists to make rare was not.
	//
	// Deliberately NOT here: `app.secret_retrieved`. An application's reach is
	// fixed by its explicit grants, and a well-behaved one reads all of them
	// every time it starts — so the signal would fire on every application at
	// every deploy, which is how a signal gets ignored. And a JIT injection
	// through the proxy is not a delivery at all: the secret goes to the
	// target, never to the operator.
	//
	// `credential.totp` joined in Phase 309. Phase 298 made the current code
	// of a vaulted TOTP seed a third way to take usable access out — the
	// code is the second factor of the account it protects — and this map,
	// written before it, did not know: the codes of every vaulted factor
	// could be collected in one window and score nothing. Counted by
	// credential like the other two.
	secretDeliveryActions = map[string]bool{
		"credential.reveal":   true,
		"credential.checkout": true,
		"credential.totp":     true,
	}
	// mintingActions are the ways an authenticated actor leaves behind a
	// credential that authenticates WITHOUT them: the value is the kind of
	// identity it belongs to. They feed access_minting and nothing else.
	//
	// Until Phase 304 none was in any map here, so by the rule at the top of
	// this block they were invisible. That is the gap an intruder with an
	// administrator's session uses first: the session will be revoked, the
	// token rotated — and the three agent keys and the spare user minted in
	// the first ten minutes will still work. Every other signal is about
	// what an actor did with their access; this one is about the access they
	// made for later.
	//
	// user.create and user.token_rotate share a kind on purpose: creating an
	// account and then rotating its token is one identity keyed, not two.
	//
	// Deliberately NOT here:
	//   - `scim.user_create`: the directory provisioning people is the system
	//     working, in bulk, every morning; its actor is the SCIM key, and a
	//     signal that fires on it is one nobody reads. Minting the SCIM key
	//     itself IS here.
	//   - `extension.token_issued` and `broker.token.exchanged`: short-lived
	//     tokens for the caller's own identity. Nothing outlives the caller.
	//   - `grant.create`, `safe.member.add`, `user.update`: they widen what an
	//     existing identity can reach. That is excess access, a different
	//     question, and one the access review answers.
	//
	// `endpoint_agent.create` and `vendor.create` joined in Phase 308: an
	// endpoint agent's key logs in to the SSH proxy on its own and becomes
	// the only way its target is reached, and a vendor login is a user with
	// a token, minted by another door. Leaving them out told an intruder
	// which keys to make.
	mintingActions = map[string]string{
		"user.create":             "user",
		"user.token_rotate":       "user",
		"agent.create":            "agent",
		"agent.identity_register": "agent-identity",
		"app.create":              "app",
		"scim.key_create":         "scim",
		"endpoint_agent.create":   "endpoint-agent",
		"vendor.create":           "vendor",
	}
)

// perActor accumulates raw signal counts for one actor while scanning events.
type perActor struct {
	counts  map[string]int
	events  int
	firstTS time.Time
	lastTS  time.Time
	// newTargets is a SET, so repeated use of one new host counts once.
	newTargets map[string]struct{}
	// brokerActivity is how many of this actor's activity events were brokered
	// tool calls, tracked alongside the total so the actor's class can be
	// derived from behaviour. See perActor.class.
	brokerActivity int
	// secrets is the SET of credentials whose secret was delivered to this
	// actor in the window. A set, for the reason newTargets is one: reading
	// the same password five times is one credential exposed, not five.
	secrets map[string]struct{}
	// minted is the SET of identities this actor issued a credential to in
	// the window, as "kind/name". A set, like the two above: rotating one
	// account's token four times is one identity keyed.
	minted map[string]struct{}
}

// actorClass is the kind of actor a finding is about — a person or an AI agent.
// It is DERIVED from behaviour rather than read from a field, because the engine
// scores audit events and an audit event carries no actor type.
type actorClass string

const (
	classHuman actorClass = "human"
	classAgent actorClass = "agent"
)

// class reports which peer pool this actor belongs to, and whether they belong
// to one at all.
//
// An actor whose activity is ENTIRELY brokered tool calls is an agent. Entirely,
// not merely mostly, on purpose: the cost of the two mistakes is not symmetric.
// Misreading a person as an agent moves them into a pool of high-volume software
// where nothing they could plausibly do looks unusual, which is exactly the
// blindness this partition exists to prevent — so a human whose trail happens to
// contain a single brokered row stays a human. The strict rule costs nothing in
// practice, because an agent identity cannot open an interactive session, a
// database session or an RDP connection at all (the broker is its only path to a
// target), so a real agent's activity is 100% brokered.
//
// An actor with NO activity events — someone who only failed to log in, say —
// has no class and takes no part in peer comparison in either direction. There
// is nothing to compare: a volume signal needs volume, and zero is not a
// quantity of work, it is the absence of any.
func (pa *perActor) class() (actorClass, bool) {
	total := pa.counts["activity"]
	if total <= 0 {
		return "", false
	}
	if pa.brokerActivity == total {
		return classAgent, true
	}
	return classHuman, true
}

// Score computes a risk finding per actor from events (the caller chooses the
// window). It is a pure function of its inputs — no clock, no I/O — so a given
// event set always yields the same findings. Findings are returned sorted by
// score descending; actors with a zero score are omitted.
func (e *Engine) Score(events []store.AuditEvent) []Finding {
	return e.ScoreWithBaseline(events, nil)
}

// ScoreWithBaseline scores events against what the actors did BEFORE them.
//
// A nil baseline scores exactly as Score does: novelty contributes nothing
// rather than marking every target new. That is the difference between a useful
// first run and an alert storm on the day it is switched on.
func (e *Engine) ScoreWithBaseline(events []store.AuditEvent, baseline *Baseline) []Finding {
	byActor := map[string]*perActor{}
	// A brokered call's outcome is written twice, by the same call id: into
	// the agent broker's chain and into its primary trail, which in pam-server
	// are both rows of the one trail. Counted twice, every agent's denials,
	// failures and executed calls weighed double (found by PAMv2's Phase 13,
	// when the agent broker's scorer, which read the chain alone, gave way to
	// this one). Each (action, call) is counted once.
	seenCalls := map[string]bool{}
	for _, ev := range events {
		if ev.Actor == "" {
			continue
		}
		if strings.HasPrefix(ev.Action, "broker.") {
			if call := callOf(ev.Detail); call != "" {
				key := ev.Actor + "/" + ev.Action + "/" + call
				if seenCalls[key] {
					continue
				}
				seenCalls[key] = true
			}
		}
		pa := byActor[ev.Actor]
		if pa == nil {
			pa = &perActor{counts: map[string]int{}, firstTS: ev.TS, lastTS: ev.TS}
			byActor[ev.Actor] = pa
		}
		pa.events++
		if ev.TS.Before(pa.firstTS) {
			pa.firstTS = ev.TS
		}
		if ev.TS.After(pa.lastTS) {
			pa.lastTS = ev.TS
		}
		switch {
		case breakGlassActions[ev.Action]:
			pa.counts["break_glass"]++
		case cmdBlockedActions[ev.Action]:
			pa.counts["command_blocked"]++
		case authFailActions[ev.Action]:
			pa.counts["auth_failure"]++
		case decryptActions[ev.Action]:
			pa.counts["decrypt_failure"]++
		case agentSignalActions[ev.Action] != "":
			pa.counts[agentSignalActions[ev.Action]]++
		}
		if secretDeliveryActions[ev.Action] {
			// A delivery whose detail names no credential cannot be attributed
			// to one and is skipped rather than pooled under "": a pool of
			// unparseable rows would count as a single credential and hide a
			// sweep, while counting each as distinct would invent one.
			if c := credentialOf(ev); c != "" {
				if pa.secrets == nil {
					pa.secrets = map[string]struct{}{}
				}
				pa.secrets[c] = struct{}{}
			}
		}
		if kind, ok := mintingActions[ev.Action]; ok {
			// A row that names nobody is skipped, as an unattributable
			// delivery is: pooled under "" it would hide a spree as one
			// identity, counted singly it would invent one.
			if name := leadingName(ev.Detail); name != "" {
				if pa.minted == nil {
					pa.minted = map[string]struct{}{}
				}
				pa.minted[kind+"/"+name] = struct{}{}
			}
		}
		if activityActions[ev.Action] {
			pa.counts["activity"]++
			if brokerAction(ev.Action) {
				// Tallied separately from the total so the peer pass can tell an
				// agent from a person (perActor.class).
				pa.brokerActivity++
			}
			if !offHoursExempt(ev.Action) && e.offHours(ev.TS) {
				pa.counts["off_hours"]++
			}
			// Novelty needs BOTH a baseline and history for this actor. Without
			// the second check every new joiner's first week reads as a stream of
			// anomalies, which is how a signal gets ignored.
			if t := targetOf(ev); t != "" && baseline.hasHistoryFor(ev.Actor) && !baseline.knows(ev.Actor, t) {
				if pa.newTargets == nil {
					pa.newTargets = map[string]struct{}{}
				}
				// Counted once per DISTINCT target: ten sessions on one new host
				// is one new thing, not ten.
				pa.newTargets[t] = struct{}{}
			}
		}
	}

	// Peer comparison is a second pass, because it needs every actor's totals.
	//
	// Actors are compared only against others of their own KIND — agents against
	// agents, people against people — because a peer group is only a peer group
	// if its members are comparable, and an AI agent is not comparable to a
	// person by volume. Agents make brokered calls continuously; people open a
	// handful of sessions a day. Pooling them puts the median where the software
	// is, and a human doing ten times their normal volume then sails under a
	// threshold set by machines: the volume signal would go quiet for exactly the
	// insider it exists to catch. The mirror image is just as wrong — one busy
	// person among many idle agents is not evidence about the person.
	//
	// Each pool applies the PeerMinActors guard independently, so a deployment
	// with two agents gets NO agent comparison rather than a nonsense one against
	// humans. A class too small to compare falls silent, which is the right
	// direction to fail: a comparison not made can be made later with more data,
	// while a confident comparison against an unrelated population produces a
	// finding an operator cannot tell from a real one.
	pools := map[actorClass]map[string]int{}
	for actor, pa := range byActor {
		class, ok := pa.class()
		if !ok {
			continue
		}
		if pools[class] == nil {
			pools[class] = map[string]int{}
		}
		pools[class][actor] = pa.counts["activity"]
	}
	for _, pool := range pools {
		threshold, ok := peerVolumes(pool, e.cfg.PeerFactor, e.cfg.PeerMinActors)
		if !ok {
			continue
		}
		for actor, count := range pool {
			if count > threshold {
				byActor[actor].counts["peer_outlier"] = 1
			}
		}
	}
	for _, pa := range byActor {
		pa.counts["new_target"] = len(pa.newTargets)
		// Only the credentials PAST the limit count, as with velocity: the
		// limit is what an ordinary working window looks like.
		if e.cfg.SweepLimit > 0 {
			if over := len(pa.secrets) - e.cfg.SweepLimit; over > 0 {
				pa.counts["vault_sweep"] = over
			}
		}
		if e.cfg.MintLimit > 0 {
			if over := len(pa.minted) - e.cfg.MintLimit; over > 0 {
				pa.counts["access_minting"] = over
			}
		}
	}

	findings := make([]Finding, 0, len(byActor))
	for actor, pa := range byActor {
		f := e.finding(actor, pa)
		if f.Score > 0 {
			findings = append(findings, f)
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Score != findings[j].Score {
			return findings[i].Score > findings[j].Score
		}
		return findings[i].Actor < findings[j].Actor
	})
	return findings
}

// finding turns one actor's raw counts into a scored, leveled Finding.
func (e *Engine) finding(actor string, pa *perActor) Finding {
	w := e.cfg.Weights
	f := Finding{Actor: actor, Events: pa.events, FirstTS: pa.firstTS, LastTS: pa.lastTS}
	add := func(name string, count, weight int) {
		if count <= 0 || weight <= 0 {
			return
		}
		pts := count * weight
		if pts > e.cfg.PerSignalCap {
			pts = e.cfg.PerSignalCap
		}
		sig := Signal{Name: name, Count: count, Points: pts}
		if info, ok := Describe(name); ok {
			sig.Theme, sig.Attack = info.Theme, info.Attack.ID
		}
		f.Signals = append(f.Signals, sig)
		f.Score += pts
	}
	add("break_glass", pa.counts["break_glass"], w.BreakGlass)
	add("command_blocked", pa.counts["command_blocked"], w.CommandBlocked)
	add("auth_failure", pa.counts["auth_failure"], w.AuthFailure)
	add("off_hours", pa.counts["off_hours"], w.OffHours)
	add("decrypt_failure", pa.counts["decrypt_failure"], w.DecryptFailure)
	// Velocity: only the sessions beyond the limit contribute.
	if over := pa.counts["activity"] - e.cfg.VelocityLimit; over > 0 {
		add("high_velocity", over, w.VelocityOver)
	}
	// History-relative signals (Phase 86). Both are absent, not zero, when there
	// is nothing to compare against — an actor with no baseline and a window with
	// no peer group simply do not carry them.
	add("new_target", pa.counts["new_target"], w.NewTarget)
	add("peer_outlier", pa.counts["peer_outlier"], w.PeerOutlier)
	// Breadth of secrets taken out as data (Phase 293). Response-eligible: a
	// reveal or checkout is recorded only after the actor authenticated and
	// passed every gate, so nobody can pin one on someone else's name.
	add("vault_sweep", pa.counts["vault_sweep"], w.VaultSweep)
	// Identities keyed past the limit (Phase 304). Response-eligible for the
	// same reason: each of these rows is written after the actor authenticated
	// and passed the route's capability check.
	add("access_minting", pa.counts["access_minting"], w.AccessMinting)
	// The agent broker's (PAMv2's Phase 13).
	add("agent_limits", pa.counts["agent_limits"], w.AgentLimits)
	add("result_redacted", pa.counts["result_redacted"], w.ResultRedacted)
	add("first_use", pa.counts["first_use"], w.FirstUse)
	add("tool_failed", pa.counts["tool_failed"], w.ToolFailed)
	f.Level = e.level(f.Score)
	// The response-eligibility score drops the signals a stranger can attribute
	// to this actor's name (see responseExcludedSignals). Everything left is
	// something the actor themselves did while authenticated.
	resp := 0
	for _, sig := range f.Signals {
		if !responseExcludedSignals[sig.Name] {
			resp += sig.Points
		}
	}
	f.ResponseScore = resp
	f.ResponseLevel = e.level(resp)
	// Present the strongest signals first.
	sort.SliceStable(f.Signals, func(i, j int) bool { return f.Signals[i].Points > f.Signals[j].Points })
	return f
}

// VolumeSignals are the signals about how MUCH an actor did rather than what
// was refused them. The agent broker leaves them out of an agent's score: its
// window is a day, where high_velocity's limit was set for the server's short
// one, and an agent's volume is bounded by its rate and budget (agent_limits).
var VolumeSignals = map[string]bool{"high_velocity": true, "peer_outlier": true, "off_hours": true, "new_target": true}

// LevelOf maps a score to its level by this engine's thresholds.
func (e *Engine) LevelOf(score int) string { return e.level(score) }

// ResponseEligible reports whether a signal may drive an automated response.
func ResponseEligible(signal string) bool { return !responseExcludedSignals[signal] }

// level maps a total score to a risk level via the configured thresholds.
func (e *Engine) level(score int) string {
	switch {
	case score >= e.cfg.CriticalScore:
		return LevelCritical
	case score >= e.cfg.HighScore:
		return LevelHigh
	case score >= e.cfg.MediumScore:
		return LevelMedium
	default:
		return LevelLow
	}
}

// offHours reports whether ts falls outside business hours or on a weekend,
// evaluated in the configured business-hours timezone (audit timestamps are
// UTC, so this converts before reading the weekday/hour).
func (e *Engine) offHours(ts time.Time) bool {
	ts = ts.In(e.cfg.Location)
	if wd := ts.Weekday(); wd == time.Saturday || wd == time.Sunday {
		return true
	}
	h := ts.Hour()
	return h < e.cfg.BusinessStart || h >= e.cfg.BusinessEnd
}

// offHoursExempt reports whether an action must be left OUT of the off_hours
// signal even though it counts as activity.
//
// (For a reader coming from Python: this is a plain package-level function
// rather than a method on Engine, because the answer depends only on WHAT was
// done — never on the clock, the config or the actor — so it needs no state.)
//
// The whole `broker.` family is exempt, because the off-hours signal encodes an
// assumption that is true of people and false of software: that working at 03:00
// is unusual and therefore worth a look. An AI agent has no working day. It runs
// whenever its queue has work, which is as likely to be 03:00 on a Sunday as
// 14:00 on a Tuesday. Scoring that would mark EVERY agent, permanently, and —
// because off-hours points accumulate per event up to the per-signal cap — at
// close to the maximum the signal can give. A detector that fires on every
// member of a class every day is one operators learn to scroll past, which is
// the same failure the novelty signal avoids by staying silent for a new joiner
// with no history.
//
// So the trade is explicit: brokered calls count as activity — velocity, peer
// comparison and new-target novelty all say something real about an agent,
// because "far more calls than the other agents" and "a host it has never
// touched" are genuine anomalies for software — but the hour of the day says
// nothing about one, so it scores nothing.
func offHoursExempt(action string) bool {
	return brokerAction(action)
}

// brokerAction reports whether an audit action was produced by the AI-agent
// access broker, which is the one thing in the trail that tells an agent's
// behaviour apart from a person's.
//
// It is a prefix test on the action name rather than a list of names on purpose:
// every action the broker emits is in scope for both of its callers — the
// off-hours exemption and the actor-class derivation — so a new broker action
// added later is classified correctly without anyone remembering to come here.
func brokerAction(action string) bool {
	return strings.HasPrefix(action, "broker.")
}

// LevelRank returns an ordinal for a level so callers can filter "high and
// above". An unknown level ranks 0 (low).
func LevelRank(level string) int {
	switch level {
	case LevelCritical:
		return 3
	case LevelHigh:
		return 2
	case LevelMedium:
		return 1
	default:
		return 0
	}
}

// leadingName is the identity an identity-minting audit row is about: the
// first field of its detail, which every action in mintingActions writes
// first — a bare name, a quoted one (auditField quotes whatever is not plain),
// or a `spiffe_id:` pair. Quote-aware, so two applications named "billing a"
// and "billing b" are two identities and not one called `"billing`.
func leadingName(detail string) string {
	detail = strings.TrimSpace(detail)
	if detail == "" {
		return ""
	}
	if detail[0] == '"' {
		if q, err := strconv.QuotedPrefix(detail); err == nil {
			return q
		}
	}
	if i := strings.IndexByte(detail, ' '); i >= 0 {
		return detail[:i]
	}
	return detail
}

// callOf is the call id a brokered call's row names (`call:<id>`), or "".
func callOf(detail string) string {
	for _, f := range strings.Fields(detail) {
		if v, ok := strings.CutPrefix(f, "call:"); ok {
			return strings.Trim(v, `"`)
		}
	}
	return ""
}
