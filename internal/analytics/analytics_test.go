package analytics

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// ev builds an audit event with a fixed timestamp.
func ev(actor, action string, ts time.Time) store.AuditEvent {
	return store.AuditEvent{Actor: actor, Action: action, TS: ts}
}

// businessTime returns a weekday timestamp inside default business hours.
func businessTime() time.Time {
	// 2026-07-20 is a Monday; 10:00 is inside 07:00–20:00.
	return time.Date(2026, 7, 20, 10, 0, 0, 0, time.UTC)
}

// TestScoreBreakGlassIsHigh proves a break-glass access alone pushes an actor to
// at least high risk, and that the finding is explainable (a break_glass signal).
func TestScoreBreakGlassIsHigh(t *testing.T) {
	e := New(DefaultConfig())
	bt := businessTime()
	findings := e.Score([]store.AuditEvent{
		ev("mallory", "breakglass.access", bt),
		ev("mallory", "session.start", bt),
	})
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
	f := findings[0]
	if f.Actor != "mallory" {
		t.Fatalf("actor = %q", f.Actor)
	}
	if LevelRank(f.Level) < LevelRank(LevelHigh) {
		t.Fatalf("break-glass should be at least high; got %s (score %d)", f.Level, f.Score)
	}
	var hasBG bool
	for _, s := range f.Signals {
		if s.Name == "break_glass" {
			hasBG = true
		}
	}
	if !hasBG {
		t.Fatalf("finding must name the break_glass signal: %+v", f.Signals)
	}
}

// TestScoreClean proves an actor doing ordinary in-hours work scores no risk.
func TestScoreClean(t *testing.T) {
	e := New(DefaultConfig())
	bt := businessTime()
	findings := e.Score([]store.AuditEvent{
		ev("alice", "session.start", bt),
		ev("alice", "session.end", bt),
		ev("alice", "ssh.exec", bt),
	})
	if len(findings) != 0 {
		t.Fatalf("clean in-hours activity should score 0 findings, got %d: %+v", len(findings), findings)
	}
}

// TestScoreOffHours proves activity outside business hours contributes risk.
func TestScoreOffHours(t *testing.T) {
	e := New(DefaultConfig())
	night := time.Date(2026, 7, 20, 3, 0, 0, 0, time.UTC) // Monday 03:00
	day := businessTime()
	night1 := e.Score([]store.AuditEvent{ev("bob", "session.start", night)})
	day1 := e.Score([]store.AuditEvent{ev("bob", "session.start", day)})
	if len(day1) != 0 {
		t.Fatalf("a single in-hours session should not score: %+v", day1)
	}
	if len(night1) != 1 || night1[0].Score <= 0 {
		t.Fatalf("an off-hours session should score > 0: %+v", night1)
	}
}

// TestScoreAuthFailureBurstAndSort proves repeated auth failures accumulate and
// that findings sort by score descending.
func TestScoreAuthFailureBurstAndSort(t *testing.T) {
	e := New(DefaultConfig())
	bt := businessTime()
	var events []store.AuditEvent
	for i := 0; i < 6; i++ {
		events = append(events, ev("prober", "proxy.auth_failed", bt))
	}
	events = append(events, ev("normal", "session.start", bt)) // scores 0, omitted
	findings := e.Score(events)
	if len(findings) != 1 || findings[0].Actor != "prober" {
		t.Fatalf("expected only prober flagged, got %+v", findings)
	}
	if findings[0].Score < 6*DefaultConfig().Weights.AuthFailure && findings[0].Score != DefaultConfig().PerSignalCap {
		t.Fatalf("auth-failure burst under-scored: %d", findings[0].Score)
	}
}

// TestOffHoursTimezone proves the off-hours signal is evaluated in the
// configured timezone, not blindly in the UTC of the audit timestamp.
func TestOffHoursTimezone(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip("tzdata unavailable")
	}
	// Monday 23:00 UTC = 19:00 EDT (July): off-hours in UTC (>= 20:00), but inside
	// business hours (07:00–20:00) in New York.
	ts := time.Date(2026, 7, 20, 23, 0, 0, 0, time.UTC)
	score := func(loc *time.Location) []Finding {
		return New(Config{Location: loc}).Score([]store.AuditEvent{
			{Actor: "bob", Action: "session.start", TS: ts},
		})
	}
	if f := score(time.UTC); len(f) != 1 {
		t.Fatalf("23:00 UTC should score off-hours when interpreted as UTC, got %+v", f)
	}
	if f := score(ny); len(f) != 0 {
		t.Fatalf("23:00 UTC = 19:00 EDT should be in-hours in New York, got %+v", f)
	}
}

// TestPerSignalCap proves a single signal category cannot exceed the cap.
func TestPerSignalCap(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PerSignalCap = 20
	e := New(cfg)
	bt := businessTime()
	var events []store.AuditEvent
	for i := 0; i < 100; i++ {
		events = append(events, ev("x", "proxy.auth_failed", bt))
	}
	f := e.Score(events)[0]
	for _, s := range f.Signals {
		if s.Points > 20 {
			t.Fatalf("signal %s exceeded cap: %d", s.Name, s.Points)
		}
	}
}

// evT builds an activity event carrying a target, which is what the novelty
// signal reads.
func evT(actor, target string, ts time.Time) store.AuditEvent {
	return store.AuditEvent{Actor: actor, Action: "session.start", TS: ts,
		Detail: "target:" + target + " cred_user:svc"}
}

// signal returns a finding's named signal, or nil.
func signal(f Finding, name string) *Signal {
	for i := range f.Signals {
		if f.Signals[i].Name == name {
			return &f.Signals[i]
		}
	}
	return nil
}

// find returns the finding for one actor, or a zero Finding.
func find(fs []Finding, actor string) Finding {
	for _, f := range fs {
		if f.Actor == actor {
			return f
		}
	}
	return Finding{}
}

// TestNoveltyNeedsHistoryToMeanAnything is the whole point of the baseline: the
// same event is unremarkable for someone who works on that host every day and
// interesting for someone who has never touched it.
func TestNoveltyScoresOnlyUnfamiliarTargets(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC) // a Monday, in hours
	past := now.Add(-72 * time.Hour)
	base := BuildBaseline([]store.AuditEvent{
		evT("alice", "web-01", past),
		evT("alice", "web-02", past),
	})
	e := New(DefaultConfig())

	// Familiar target: no novelty.
	f := find(e.ScoreWithBaseline([]store.AuditEvent{evT("alice", "web-01", now)}, base), "alice")
	if s := signal(f, "new_target"); s != nil {
		t.Fatalf("a target alice uses every day scored as novel: %+v", s)
	}
	// Unfamiliar target: novelty, counted once however many sessions.
	f = find(e.ScoreWithBaseline([]store.AuditEvent{
		evT("alice", "dc-01", now), evT("alice", "dc-01", now), evT("alice", "vault-01", now),
	}, base), "alice")
	s := signal(f, "new_target")
	if s == nil {
		t.Fatal("access to two never-before-used targets scored no novelty")
	}
	if s.Count != 2 {
		t.Fatalf("new_target count = %d, want 2 (distinct targets, not sessions)", s.Count)
	}
}

// TestNoveltyIsSilentWithoutHistory guards the failure mode that would get this
// signal switched off: on the first run, and for every new joiner, EVERY target
// is unfamiliar. Scoring that is an alert storm, and an alert storm is how
// people learn to ignore alerts.
func TestNoveltyIsSilentWithoutHistory(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)
	e := New(DefaultConfig())
	for _, tc := range []struct {
		name string
		base *Baseline
	}{
		{"no baseline at all", nil},
		{"baseline that does not know this actor", BuildBaseline([]store.AuditEvent{evT("bob", "web-01", now.Add(-time.Hour))})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := find(e.ScoreWithBaseline([]store.AuditEvent{evT("newjoiner", "dc-01", now)}, tc.base), "newjoiner")
			if s := signal(f, "new_target"); s != nil {
				t.Fatalf("scored novelty with nothing to compare against: %+v", s)
			}
		})
	}
}

// TestPeerOutlierFlagsTheOutlierAndNotThePeers proves what this fixture can
// actually show: an actor well above the group is flagged and the group is not.
//
// It deliberately does NOT claim to prove "median, not mean". With a single
// outlier both statistics reach the same verdict here, so a test named for that
// distinction would be asserting something it cannot see. The median is still
// the right choice — it is the one that stays put when several actors are
// extreme — but that is a design argument recorded in peerVolumes, not a claim
// this test earns.
func TestPeerOutlierFlagsTheOutlierAndNotThePeers(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)
	var events []store.AuditEvent
	// Five peers with two sessions each: median 2, threshold 2*3 = 6.
	for _, who := range []string{"a", "b", "c", "d", "e"} {
		events = append(events, evT(who, "web-01", now), evT(who, "web-01", now))
	}
	// One actor far above them.
	for range 12 {
		events = append(events, evT("mallory", "web-01", now))
	}
	fs := New(DefaultConfig()).ScoreWithBaseline(events, nil)
	if s := signal(find(fs, "mallory"), "peer_outlier"); s == nil {
		t.Fatal("an actor with 6x the peer median was not flagged as an outlier")
	}
	for _, who := range []string{"a", "b", "c", "d", "e"} {
		if s := signal(find(fs, who), "peer_outlier"); s != nil {
			t.Fatalf("ordinary actor %s was flagged as a peer outlier: %+v", who, s)
		}
	}
}

// TestPeerOutlierNeedsAPeerGroup: two people are not a distribution, and
// flagging one of them teaches nobody anything.
func TestPeerOutlierNeedsAPeerGroup(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)
	events := []store.AuditEvent{evT("a", "web-01", now)}
	for range 20 {
		events = append(events, evT("busy", "web-01", now))
	}
	fs := New(DefaultConfig()).ScoreWithBaseline(events, nil)
	if s := signal(find(fs, "busy"), "peer_outlier"); s != nil {
		t.Fatalf("flagged an outlier against a peer group of two: %+v", s)
	}
}

// TestTargetOfParsesTheAuditDetail covers the extraction the novelty signal
// depends on, including the quoted form auditField produces.
func TestTargetOfParsesTheAuditDetail(t *testing.T) {
	for detail, want := range map[string]string{
		"target:web-01 cred_user:svc":       "web-01",
		`target:"Prod DB 01" cred_user:svc`: "Prod DB 01",
		"cred_user:svc target:db-02":        "db-02",
		"target:db-03":                      "db-03",
		"user:alice action:login":           "",
		"":                                  "",
	} {
		if got := targetOf(store.AuditEvent{Detail: detail}); got != want {
			t.Errorf("targetOf(%q) = %q, want %q", detail, got, want)
		}
	}
}

// TestResponseScoreExcludesAuthFailures pins the fix for the session-DoS: risk
// from auth failures — which carry an attacker-CHOSEN, unauthenticated name — is
// visible in Level (so it alerts) but excluded from ResponseLevel (so it drives
// no automated action against the named account).
func TestResponseScoreExcludesAuthFailures(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)
	e := New(DefaultConfig())

	// Pure failed logins under a victim's name, enough to peg the full score.
	var evs []store.AuditEvent
	for range 15 {
		evs = append(evs, ev("victim", "login.failed", now))
	}
	f := find(e.Score(evs), "victim")
	if f.Level != LevelCritical {
		t.Fatalf("full level = %s, want critical (the alert must still fire)", f.Level)
	}
	if f.ResponseLevel != LevelLow {
		t.Fatalf("response level = %s, want low — auth failures under a name the actor "+
			"did not choose must not drive a response against them", f.ResponseLevel)
	}

	// A genuinely authenticated bad actor: response level tracks the full level,
	// so the response still fires for someone who actually did something.
	bg := []store.AuditEvent{ev("mallory", "breakglass.access", now), ev("mallory", "breakglass.access", now)}
	fb := find(e.Score(bg), "mallory")
	if fb.Level != LevelCritical || fb.ResponseLevel != LevelCritical {
		t.Fatalf("an authenticated critical actor must keep a critical response level, got level=%s response=%s",
			fb.Level, fb.ResponseLevel)
	}

	// Mixed: an attacker cannot PUSH a legitimately-active actor over the response
	// threshold by adding failed logins under their name.
	mixed := []store.AuditEvent{evT("dana", "web-01", now)} // one ordinary session
	for range 15 {
		mixed = append(mixed, ev("dana", "login.failed", now))
	}
	fm := find(e.Score(mixed), "dana")
	if fm.ResponseLevel == LevelCritical || fm.ResponseLevel == LevelHigh {
		t.Fatalf("failed logins pushed a legitimate actor's RESPONSE level to %s", fm.ResponseLevel)
	}
}

// evBroker builds a brokered tool-call audit event as the primary audit trail
// records it (Phase 161): an outcome-bearing action name, and a detail carrying
// `tool:<name> status:<s> call:<id>` plus `target:<name>` when the call's
// arguments named a target. Pass target "" for a call that names none.
// brokerCalls numbers the synthetic calls evBroker writes.
var brokerCalls int

func evBroker(actor, action, target string, ts time.Time) store.AuditEvent {
	status := action
	if i := strings.LastIndex(action, "."); i >= 0 {
		status = action[i+1:]
	}
	// Each row is its own call: the engine counts a call's outcome once
	// (PAMv2's Phase 13), so rows sharing an id would be one call.
	brokerCalls++
	detail := "tool:ssh_exec status:" + status + " call:c-" + strconv.Itoa(brokerCalls)
	if target != "" {
		detail += " target:" + target
	}
	return store.AuditEvent{Actor: actor, Action: action, TS: ts, Detail: detail}
}

// TestBrokeredCallsCountAsActivity proves the gap Phase 161 closes: an AI agent
// hammering the broker used to score nothing at all, because none of the
// broker's actions were in any signal map. Now an executed call is activity, so
// the volume signals — velocity and peer outlier — see agents.
//
// The control case is the honest half of the proof: the SAME burst of calls
// that never executed still scores nothing, so what is being tested is
// membership of the activity set, not "any event with broker in the name".
func TestBrokeredCallsCountAsActivity(t *testing.T) {
	bt := businessTime()
	e := New(DefaultConfig())

	t.Run("velocity", func(t *testing.T) {
		var evs []store.AuditEvent
		for range 20 { // well past the default VelocityLimit of 8
			evs = append(evs, evBroker("agent-7", "broker.tool_call.executed", "web-01", bt))
		}
		f := find(e.Score(evs), "agent-7")
		if f.Score <= 0 {
			t.Fatalf("20 executed brokered calls scored nothing: %+v", f)
		}
		s := signal(f, "high_velocity")
		if s == nil {
			t.Fatalf("a burst of brokered calls produced no velocity signal: %+v", f.Signals)
		}
		if want := 20 - DefaultConfig().VelocityLimit; s.Count != want {
			t.Fatalf("high_velocity count = %d, want %d (only the calls past the limit)", s.Count, want)
		}
	})

	t.Run("peer outlier among agents", func(t *testing.T) {
		var evs []store.AuditEvent
		// Five ordinary agents, two calls each: median 2, threshold 2*3 = 6.
		for _, who := range []string{"agent-a", "agent-b", "agent-c", "agent-d", "agent-e"} {
			evs = append(evs,
				evBroker(who, "broker.tool_call.executed", "web-01", bt),
				evBroker(who, "broker.tool_call.executed", "web-01", bt))
		}
		for range 12 {
			evs = append(evs, evBroker("agent-runaway", "broker.tool_call.executed", "web-01", bt))
		}
		fs := e.Score(evs)
		if s := signal(find(fs, "agent-runaway"), "peer_outlier"); s == nil {
			t.Fatalf("an agent doing 6x its peers' brokered volume was not an outlier: %+v", find(fs, "agent-runaway"))
		}
		for _, who := range []string{"agent-a", "agent-b", "agent-c", "agent-d", "agent-e"} {
			if s := signal(find(fs, who), "peer_outlier"); s != nil {
				t.Fatalf("ordinary agent %s flagged as an outlier: %+v", who, s)
			}
		}
	})

	t.Run("control: calls that never executed are not activity", func(t *testing.T) {
		var evs []store.AuditEvent
		for range 20 {
			evs = append(evs, evBroker("agent-7", "broker.tool_call.pending_approval", "web-01", bt))
		}
		if fs := e.Score(evs); len(fs) != 0 {
			t.Fatalf("calls awaiting approval did no privileged work and must not score: %+v", fs)
		}
	})
}

// TestOffHoursExemptsBrokeredCallsButNotHumans is the deliberate asymmetry, with
// both actors in one test so it cannot be changed by accident: at the very same
// 03:00 timestamp the human session scores off-hours and the agent's brokered
// call does not. An agent has no working day, so the hour tells us nothing about
// it; marking every agent every night would make the signal noise.
func TestOffHoursExemptsBrokeredCallsButNotHumans(t *testing.T) {
	night := time.Date(2026, 7, 20, 3, 0, 0, 0, time.UTC) // a Monday, 03:00
	fs := New(DefaultConfig()).Score([]store.AuditEvent{
		ev("human-alice", "session.start", night),
		evBroker("agent-7", "broker.tool_call.executed", "web-01", night),
	})

	if s := signal(find(fs, "human-alice"), "off_hours"); s == nil {
		t.Fatalf("a human session at 03:00 must still score off-hours: %+v", find(fs, "human-alice"))
	}
	if s := signal(find(fs, "agent-7"), "off_hours"); s != nil {
		t.Fatalf("an agent's brokered call at 03:00 scored off-hours: %+v", s)
	}
	if f := find(fs, "agent-7"); f.Score != 0 {
		t.Fatalf("a single ordinary brokered call should score nothing at all, got %d: %+v", f.Score, f.Signals)
	}
	// And the exemption is about the hour only — the same call still counted as
	// activity, which is what the volume signals read.
	if !offHoursExempt("broker.tool_call.executed") || offHoursExempt("session.start") {
		t.Fatal("offHoursExempt must cover the broker family and nothing else here")
	}
}

// TestBrokerRefusalsAreCommandBlockedAndDriveResponse proves the classification
// choice that matters operationally: a denied tool call, a refused approval and
// a quarantined agent's rejected authentication all land in command_blocked, and
// — unlike auth_failure — they are allowed to drive an automated response,
// because in all three cases the actor had already authenticated as themselves
// and so the risk cannot be pinned on them by a stranger.
func TestBrokerRefusalsAreCommandBlockedAndDriveResponse(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC) // a Monday, in hours
	e := New(DefaultConfig())

	for _, action := range []string{
		"broker.tool_call.denied",
		"broker.approval.refused",
		"agent.quarantine_refused",
	} {
		t.Run(action, func(t *testing.T) {
			f := find(e.Score([]store.AuditEvent{evBroker("agent-7", action, "web-01", now)}), "agent-7")
			s := signal(f, "command_blocked")
			if s == nil {
				t.Fatalf("%s did not score as command_blocked: %+v", action, f.Signals)
			}
			if s.Count != 1 {
				t.Fatalf("command_blocked count = %d, want 1", s.Count)
			}
			if signal(f, "auth_failure") != nil {
				t.Fatalf("%s must not be classified as auth_failure — it is forgeable-name risk that it is not", action)
			}
			if f.ResponseScore != f.Score || f.ResponseScore <= 0 {
				t.Fatalf("%s must be able to drive a response: score=%d response=%d",
					action, f.Score, f.ResponseScore)
			}
			if LevelRank(f.ResponseLevel) < LevelRank(LevelMedium) {
				t.Fatalf("%s response level = %s, want at least medium", action, f.ResponseLevel)
			}
		})
	}

	// The contrast that gives the above its meaning: an unauthenticated party
	// failing logins under a name still drives no response for that name.
	var failures []store.AuditEvent
	for range 15 {
		failures = append(failures, ev("agent-7", "login.failed", now))
	}
	if f := find(e.Score(failures), "agent-7"); f.ResponseLevel != LevelLow {
		t.Fatalf("auth failures must stay response-excluded, got %s", f.ResponseLevel)
	}
}

// TestBrokeredCallNoveltyOnNewTarget proves the novelty signal now works for
// agents: the target name the broker records in the call's detail is the same
// `target:` token the baseline reads, so an agent reaching a host it has never
// used before is visible exactly as a human would be — and a host it uses every
// day still is not.
func TestBrokeredCallNoveltyOnNewTarget(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)
	past := now.Add(-72 * time.Hour)
	base := BuildBaseline([]store.AuditEvent{
		evBroker("agent-7", "broker.tool_call.executed", "api-01", past),
		evBroker("agent-7", "broker.tool_call.executed", "api-02", past),
	})
	e := New(DefaultConfig())

	f := find(e.ScoreWithBaseline([]store.AuditEvent{
		evBroker("agent-7", "broker.tool_call.executed", "api-01", now),
	}, base), "agent-7")
	if s := signal(f, "new_target"); s != nil {
		t.Fatalf("a host the agent works on every day scored as novel: %+v", s)
	}

	f = find(e.ScoreWithBaseline([]store.AuditEvent{
		evBroker("agent-7", "broker.tool_call.executed", "dc-01", now),
		evBroker("agent-7", "broker.tool_call.executed", "dc-01", now),
		evBroker("agent-7", "broker.tool_call.executed", "vault-01", now),
	}, base), "agent-7")
	s := signal(f, "new_target")
	if s == nil {
		t.Fatalf("an agent reaching two never-used targets scored no novelty: %+v", f.Signals)
	}
	if s.Count != 2 {
		t.Fatalf("new_target count = %d, want 2 (distinct targets, not calls)", s.Count)
	}
}

// TestPeerOutlierComparesLikeWithLike pins the regression that adding brokered
// calls to the activity set would otherwise ship: agents are high-volume by
// nature, so pooling them with people drags the median up by an order of
// magnitude and the human outlier disappears under a threshold set by software.
//
// The fixture is the realistic shape of a deployment: a crowd of busy agents, a
// handful of ordinary humans, and one human doing ten times their peers' volume.
// That human is the person an insider-threat signal exists to surface, and they
// must still be surfaced with the agents present.
func TestPeerOutlierComparesLikeWithLike(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC) // a Monday, in hours
	humans := []string{"alice", "bob", "carol", "dave", "erin"}
	var agents []string
	var evs []store.AuditEvent

	// Ten agents at 100 brokered calls each — a normal day for software.
	for i := range 10 {
		who := fmt.Sprintf("agent-%d", i)
		agents = append(agents, who)
		for range 100 {
			evs = append(evs, evBroker(who, "broker.tool_call.executed", "web-01", now))
		}
	}
	// Five ordinary humans at 5 sessions each: human median 5, threshold 5*3 = 15.
	for _, who := range humans {
		for range 5 {
			evs = append(evs, evT(who, "web-01", now))
		}
	}
	// One human at ten times their peers — and still far below every agent, so a
	// single pooled median hides them completely.
	for range 50 {
		evs = append(evs, evT("mallory", "web-01", now))
	}

	fs := New(DefaultConfig()).Score(evs)
	if s := signal(find(fs, "mallory"), "peer_outlier"); s == nil {
		t.Fatalf("a human at 10x their HUMAN peers was hidden by a crowd of busier agents: %+v",
			find(fs, "mallory"))
	}
	for _, who := range humans {
		if s := signal(find(fs, who), "peer_outlier"); s != nil {
			t.Fatalf("ordinary human %s flagged as an outlier: %+v", who, s)
		}
	}
	for _, who := range agents {
		if s := signal(find(fs, who), "peer_outlier"); s != nil {
			t.Fatalf("agent %s doing exactly what its peers do was flagged: %+v", who, s)
		}
	}
}

// TestPeerOutlierClassTooSmallFallsSilent proves each class keeps the
// PeerMinActors guard on its own: a deployment with two agents gets NO agent
// peer comparison rather than a nonsense one against people. Silence is the
// right failure direction — a missed comparison is recoverable, a confident
// comparison against an unrelated population is not.
func TestPeerOutlierClassTooSmallFallsSilent(t *testing.T) {
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)
	var evs []store.AuditEvent
	for _, who := range []string{"alice", "bob", "carol", "dave", "erin"} {
		for range 5 {
			evs = append(evs, evT(who, "web-01", now))
		}
	}
	evs = append(evs, evBroker("agent-quiet", "broker.tool_call.executed", "web-01", now))
	for range 500 {
		evs = append(evs, evBroker("agent-busy", "broker.tool_call.executed", "web-01", now))
	}

	fs := New(DefaultConfig()).Score(evs)
	if s := signal(find(fs, "agent-busy"), "peer_outlier"); s != nil {
		t.Fatalf("flagged an agent against a peer group of two agents (or against humans): %+v", s)
	}
}

// TestAgentAdmissionRefusalsScoreAsBlocked pins Phase 185's half of the
// detection-parity fix: an authenticated identity being refused at the door is a
// behavioural signal, and until this phase most of those refusals scored zero.
//
// The engine counted `agent.quarantine_refused` and nothing else from the agent
// admission path, so an identity hammering the door while unenrolled — or with a
// workload its posture system would not vouch for — looked exactly like an
// identity that had gone quiet.
func TestAgentAdmissionRefusalsScoreAsBlocked(t *testing.T) {
	for _, action := range []string{
		"agent.not_enrolled", "agent.posture_denied",
		"broker.token.refused", "forward.refused", "k8s.refused",
		"winrm.refused", "sftp.blocked",
	} {
		if !cmdBlockedActions[action] {
			t.Errorf("%s is a refusal of an authenticated party and should count as a blocked command", action)
		}
	}
	// And the one that is deliberately absent: nothing was blocked — the
	// approval went through — so counting it would inflate a signal that is
	// allowed to drive an automated response.
	if cmdBlockedActions["broker.approval.four_eyes_unverified"] {
		t.Error("four_eyes_unverified is not a blocked command: the call was approved, only unverifiably")
	}
}

// delivery builds a secret-delivery audit event the way the API writes one.
func delivery(actor, action string, credential int) store.AuditEvent {
	detail := fmt.Sprintf("credential:%d target:3 user:root", credential)
	if action == "credential.checkout" {
		detail = fmt.Sprintf("checkout:%d credential:%d target:db-01 until:2026-12-01T11:00:00Z", 900+credential, credential)
	}
	return store.AuditEvent{Actor: actor, Action: action, Detail: detail, TS: businessTime()}
}

// signalOf returns the named signal of a finding, and whether it is there.
func signalOf(f Finding, name string) (Signal, bool) {
	for _, s := range f.Signals {
		if s.Name == name {
			return s, true
		}
	}
	return Signal{}, false
}

// TestVaultSweepScoresBreadthNotRepetition is Phase 293 in one test. Mallory
// takes eleven different secrets out of the vault in one window; Alice reads
// the same one eleven times. Before this phase both scored zero. Now the first
// is critical and the second is nothing — the signal is about how much of the
// vault was exposed, not how many requests were made.
func TestVaultSweepScoresBreadthNotRepetition(t *testing.T) {
	e := New(DefaultConfig())
	var events []store.AuditEvent
	for c := 1; c <= 11; c++ {
		action := "credential.reveal"
		if c%2 == 0 {
			action = "credential.checkout" // both doors count toward one set
		}
		events = append(events, delivery("mallory", action, c))
		events = append(events, delivery("alice", "credential.reveal", 7))
	}
	findings := e.Score(events)
	if len(findings) != 1 || findings[0].Actor != "mallory" {
		t.Fatalf("findings = %+v, want only mallory", findings)
	}
	f := findings[0]
	sig, ok := signalOf(f, "vault_sweep")
	if !ok {
		t.Fatalf("no vault_sweep signal: %+v", f.Signals)
	}
	// Eleven distinct, limit five: six past the limit, fifteen points each.
	if sig.Count != 6 || sig.Points != 90 {
		t.Fatalf("vault_sweep = count %d points %d, want 6 and 90", sig.Count, sig.Points)
	}
	if f.Level != LevelCritical {
		t.Fatalf("level = %s (score %d), want critical", f.Level, f.Score)
	}
	// The actor authenticated and passed every gate before each row was
	// written, so this may drive an automated response.
	if f.ResponseLevel != LevelCritical {
		t.Fatalf("response level = %s, want critical", f.ResponseLevel)
	}
}

// TestVaultSweepIsSilentAtTheLimit: a working window — the limit itself — is
// not a finding, and the first credential past it is a low one.
func TestVaultSweepIsSilentAtTheLimit(t *testing.T) {
	e := New(DefaultConfig())
	var events []store.AuditEvent
	for c := 1; c <= 5; c++ {
		events = append(events, delivery("alice", "credential.reveal", c))
	}
	if findings := e.Score(events); len(findings) != 0 {
		t.Fatalf("five distinct reveals scored: %+v", findings)
	}
	events = append(events, delivery("alice", "credential.reveal", 6))
	findings := e.Score(events)
	if len(findings) != 1 || findings[0].Score != 15 || findings[0].Level != LevelLow {
		t.Fatalf("six distinct reveals = %+v, want one low finding of 15", findings)
	}
}

// TestVaultSweepIgnoresApplicationsAndInjection pins the two exclusions. An
// application reading every secret it was granted is what an application
// does, and a session through the proxy delivers the secret to the target,
// not to the person.
func TestVaultSweepIgnoresApplicationsAndInjection(t *testing.T) {
	e := New(DefaultConfig())
	var events []store.AuditEvent
	for c := 1; c <= 30; c++ {
		events = append(events, store.AuditEvent{
			Actor: "app:billing", Action: "app.secret_retrieved", TS: businessTime(),
			Detail: fmt.Sprintf("credential:%d target:db-%d user:svc", c, c),
		})
	}
	for _, f := range e.Score(events) {
		if _, ok := signalOf(f, "vault_sweep"); ok {
			t.Fatalf("an application's retrievals scored as a sweep: %+v", f)
		}
	}
	events = events[:0]
	for c := 1; c <= 7; c++ {
		events = append(events, store.AuditEvent{
			Actor: "alice", Action: "session.start", TS: businessTime(),
			Detail: fmt.Sprintf("target:host-%d credential:%d", c, c),
		})
	}
	for _, f := range e.Score(events) {
		if _, ok := signalOf(f, "vault_sweep"); ok {
			t.Fatalf("JIT-injected sessions scored as a sweep: %+v", f)
		}
	}
}

// TestVaultSweepLimitConfiguresAndDisables: zero is "unset" and takes the
// default; a negative limit turns the signal off; a custom limit moves the
// line.
func TestVaultSweepLimitConfiguresAndDisables(t *testing.T) {
	var events []store.AuditEvent
	for c := 1; c <= 12; c++ {
		events = append(events, delivery("mallory", "credential.reveal", c))
	}
	cfg := DefaultConfig()
	cfg.SweepLimit = 0
	if f := New(cfg).Score(events); len(f) != 1 {
		t.Fatalf("limit 0 (unset) did not take the default: %+v", f)
	}
	cfg.SweepLimit = -1
	if f := New(cfg).Score(events); len(f) != 0 {
		t.Fatalf("a negative limit did not turn the signal off: %+v", f)
	}
	cfg.SweepLimit = 10
	f := New(cfg).Score(events)
	if len(f) != 1 {
		t.Fatalf("limit 10: findings = %+v", f)
	}
	if sig, _ := signalOf(f[0], "vault_sweep"); sig.Count != 2 {
		t.Fatalf("limit 10: count = %d, want 2", sig.Count)
	}
}

// TestCredentialOfParsesTheAuditDetail covers the parser the signal rests on,
// including the value that only LOOKS like the key.
func TestCredentialOfParsesTheAuditDetail(t *testing.T) {
	cases := map[string]string{
		"credential:12 target:3 user:root":              "12",
		"checkout:5 credential:12 target:db-01 until:x": "12",
		"credential:12": "12",
		"credential:12 target:3 user:root via:agent-broker": "12",
		"target:3 user:root":               "",
		"credential: target:3":             "",
		"credential:abc target:3":          "",
		"credential:12x target:3":          "",
		"reason:reveal-disabled-by-policy": "",
		"":                                 "",
	}
	for detail, want := range cases {
		if got := credentialOf(store.AuditEvent{Detail: detail}); got != want {
			t.Errorf("credentialOf(%q) = %q, want %q", detail, got, want)
		}
	}
}

// mint is one identity-minting audit row, in the shape the API writes it.
func mint(actor, action, detail string) store.AuditEvent {
	return store.AuditEvent{TS: businessTime(), Actor: actor, Action: action, Detail: detail}
}

// TestAccessMintingScoresIdentitiesLeftBehind is Phase 304 in one test.
// Mallory, holding an administrator's session, keys eleven identities in one
// window — users, agents, applications, a SCIM key, a workload identity.
// Alice rotates one account's token eleven times. Before this phase both
// scored zero. Now the first is critical and the second is nothing: the
// signal counts the access that will outlive the actor's own.
func TestAccessMintingScoresIdentitiesLeftBehind(t *testing.T) {
	e := New(DefaultConfig())
	events := []store.AuditEvent{
		mint("mallory", "user.create", "spare1 role:admin"),
		mint("mallory", "user.create", "spare2 role:user ip_allowlist:10.0.0.0/8"),
		mint("mallory", "user.token_rotate", "oldadmin token_expires:2027-01-01T00:00:00Z"),
		mint("mallory", "agent.create", "bot-a owner:mallory expires:never"),
		mint("mallory", "agent.create", "bot-b owner:mallory expires:never"),
		mint("mallory", "agent.identity_register", "spiffe_id:spiffe://corp/agent/x owner:mallory"),
		mint("mallory", "app.create", "ci owner:mallory"),
		mint("mallory", "app.create", `ci2 owner:mallory oidc_subject:"repo:acme/x:ref:refs/heads/main"`),
		mint("mallory", "scim.key_create", "hr-sync owner:mallory"),
		mint("mallory", "user.create", "spare3 role:auditor"),
		mint("mallory", "user.create", "spare4 role:user"),
	}
	for i := 0; i < 11; i++ {
		events = append(events, mint("alice", "user.token_rotate", "bob"))
	}
	findings := e.Score(events)
	if len(findings) != 1 || findings[0].Actor != "mallory" {
		t.Fatalf("findings = %+v, want only mallory", findings)
	}
	f := findings[0]
	sig, ok := signalOf(f, "access_minting")
	if !ok {
		t.Fatalf("no access_minting signal: %+v", f.Signals)
	}
	// Eleven distinct, limit three: eight past the limit, ten points each.
	if sig.Count != 8 || sig.Points != 80 {
		t.Fatalf("access_minting = count %d points %d, want 8 and 80", sig.Count, sig.Points)
	}
	if f.Level != LevelCritical || f.ResponseLevel != LevelCritical {
		t.Fatalf("level = %s, response level = %s (score %d), want critical for both", f.Level, f.ResponseLevel, f.Score)
	}
}

// TestAccessMintingCountsAnIdentityOnce: creating an account and then
// rotating its token is one identity keyed; a user and an agent that share a
// name are two; and the limit itself is silent.
func TestAccessMintingCountsAnIdentityOnce(t *testing.T) {
	e := New(DefaultConfig())
	events := []store.AuditEvent{
		mint("admin", "user.create", "carol role:user"),
		mint("admin", "user.token_rotate", "carol"),
		mint("admin", "user.token_rotate", "carol token_expires:2027-01-01T00:00:00Z"),
		mint("admin", "agent.create", "carol owner:admin expires:never"),
		mint("admin", "app.create", "deploy owner:admin"),
	}
	// carol the user, carol the agent, deploy the application: three — the limit.
	if f := e.Score(events); len(f) != 0 {
		t.Fatalf("three identities, the limit itself, scored: %+v", f)
	}
	events = append(events, mint("admin", "app.create", "deploy2 owner:admin"))
	f := e.Score(events)
	if len(f) != 1 {
		t.Fatalf("four identities: findings = %+v", f)
	}
	if sig, _ := signalOf(f[0], "access_minting"); sig.Count != 1 || sig.Points != 10 {
		t.Fatalf("four identities: %+v, want count 1 points 10", sig)
	}
}

// TestAccessMintingIgnoresProvisioningAndShortLivedTokens pins the
// exclusions: the directory provisioning people, a caller's own short-lived
// tokens, and widening an existing identity's reach are not minting.
func TestAccessMintingIgnoresProvisioningAndShortLivedTokens(t *testing.T) {
	e := New(DefaultConfig())
	var events []store.AuditEvent
	for i := 0; i < 40; i++ {
		n := strconv.Itoa(i)
		events = append(events,
			mint("scim:hr-sync", "scim.user_create", "user"+n+" role:user"),
			mint("dave", "extension.token_issued", "ttl:8h0m0s"),
			mint("agent:bot", "broker.token.exchanged", "audience:svc"+n),
			mint("erin", "grant.create", "user"+n+" target:db-01"),
			mint("erin", "safe.member.add", "safe:ops member:user"+n),
			mint("erin", "user.update", "user"+n+" role:admin"),
		)
	}
	for _, f := range e.Score(events) {
		if _, ok := signalOf(f, "access_minting"); ok {
			t.Fatalf("%s scored access_minting for something that mints nothing lasting: %+v", f.Actor, f.Signals)
		}
	}
}

// TestAccessMintingLimitConfiguresAndDisables mirrors the sweep limit: zero
// is "unset", negative is off, and a custom limit moves the line.
func TestAccessMintingLimitConfiguresAndDisables(t *testing.T) {
	var events []store.AuditEvent
	for i := 0; i < 12; i++ {
		events = append(events, mint("mallory", "agent.create", "bot"+strconv.Itoa(i)+" owner:mallory expires:never"))
	}
	cfg := DefaultConfig()
	cfg.MintLimit = 0
	if f := New(cfg).Score(events); len(f) != 1 {
		t.Fatalf("limit 0 (unset) did not take the default: %+v", f)
	}
	cfg.MintLimit = -1
	if f := New(cfg).Score(events); len(f) != 0 {
		t.Fatalf("a negative limit did not turn the signal off: %+v", f)
	}
	cfg.MintLimit = 10
	f := New(cfg).Score(events)
	if len(f) != 1 {
		t.Fatalf("limit 10: findings = %+v", f)
	}
	if sig, _ := signalOf(f[0], "access_minting"); sig.Count != 2 {
		t.Fatalf("limit 10: count = %d, want 2", sig.Count)
	}
}

// TestLeadingNameReadsTheFirstField covers the parser the signal rests on,
// including the quoted name whose first word is shared with another's.
func TestLeadingNameReadsTheFirstField(t *testing.T) {
	cases := map[string]string{
		"carol role:user":     "carol",
		"carol":               "carol",
		`"billing a" owner:x`: `"billing a"`,
		`"billing b" owner:x`: `"billing b"`,
		"spiffe_id:spiffe://corp/agent/x owner:m": "spiffe_id:spiffe://corp/agent/x",
		"  padded owner:x":                        "padded",
		"":                                        "",
		`"unterminated owner:x`:                   `"unterminated`,
		"bot-a owner:mallory expires:never session:ab": "bot-a",
	}
	for in, want := range cases {
		if got := leadingName(in); got != want {
			t.Errorf("leadingName(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestAccessMintingCountsEndpointAgentsAndVendorLogins is Phase 308. Two
// ways of leaving a working credential behind were not counted: an endpoint
// agent's key (Phase 153), which logs in to the SSH proxy as
// endpoint-agent:<name> and becomes the only way its target is reached, and
// a vendor login (Phase 29), which is a user account with a token minted by
// another door. An intruder who knew the list could have minted those
// instead. Each is one identity, by the id or name its row leads with.
func TestAccessMintingCountsEndpointAgentsAndVendorLogins(t *testing.T) {
	e := New(DefaultConfig())
	events := []store.AuditEvent{
		mint("mallory", "endpoint_agent.create", "agent:1 name:edge-a target:db-01 kind:tunnel"),
		mint("mallory", "endpoint_agent.create", "agent:2 name:edge-b target:web-01 kind:tunnel"),
		mint("mallory", "endpoint_agent.create", "agent:3 name:edge-c target:rdp-01 kind:probe"),
		mint("mallory", "vendor.create", `vendor:acme-tech org:"ACME"`),
		mint("mallory", "vendor.create", `vendor:acme-tech2 org:"ACME"`),
	}
	f := e.Score(events)
	if len(f) != 1 || f[0].Actor != "mallory" {
		t.Fatalf("findings = %+v, want only mallory", f)
	}
	// Five distinct identities, limit three: two past it.
	if sig, ok := signalOf(f[0], "access_minting"); !ok || sig.Count != 2 || sig.Points != 20 {
		t.Fatalf("access_minting = %+v, want count 2 points 20", sig)
	}
}

// TestVaultSweepCountsOneTimeCodes is Phase 309. Phase 298 added a third way
// to take usable access out of the vault — the current code of a TOTP
// credential, for the account that factor protects — and Phase 293's
// vault_sweep, written before it, counted only reveals and checkouts. Asking
// for the code of every vaulted second factor in one window scored nothing.
// A code is counted by its credential, like a reveal: the same factor asked
// for twice is one credential, and a reveal of a password plus a code of the
// TOTP seed on the same account are two.
func TestVaultSweepCountsOneTimeCodes(t *testing.T) {
	e := New(DefaultConfig())
	var events []store.AuditEvent
	for i := 1; i <= 7; i++ {
		events = append(events, store.AuditEvent{TS: businessTime(), Actor: "mallory", Action: "credential.totp",
			Detail: fmt.Sprintf("credential:%d target:%d user:root-mfa", 100+i, i)})
	}
	// The same factor again is not a new credential.
	events = append(events, store.AuditEvent{TS: businessTime(), Actor: "mallory", Action: "credential.totp",
		Detail: "credential:101 target:1 user:root-mfa"})
	f := e.Score(events)
	if len(f) != 1 || f[0].Actor != "mallory" {
		t.Fatalf("findings = %+v, want mallory", f)
	}
	// Seven distinct, limit five: two past it.
	if sig, ok := signalOf(f[0], "vault_sweep"); !ok || sig.Count != 2 {
		t.Fatalf("vault_sweep = %+v, want count 2", sig)
	}
}

// TestABrokeredCallCountsOnce is PAMv2's Phase 13: the agent broker writes
// a call's outcome into its chain and into its primary trail, both rows of
// the one trail in pam-server, under the same call id; the engine counts it
// once, and the agent broker's own signals (a limit hit, a redaction, a
// first use, a failure) are scored with their catalog entries.
func TestABrokeredCallCountsOnce(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	ev := func(action, detail string) store.AuditEvent {
		return store.AuditEvent{TS: now, Actor: "bot", Action: action, Detail: detail}
	}
	events := []store.AuditEvent{
		ev("broker.tool_call.denied", "call:abc tool:db_query"),
		ev("broker.tool_call.denied", "tool:\"db_query\" call:abc status:denied via:mcp"),
		ev("agent.rate_limited", "agent:bot"),
		ev("broker.result.redacted", "call:def redactions:1"),
		ev("agent.first_use", "agent:bot tool:ssh_exec target:web-01"),
		ev("broker.tool_call.failed", "call:ghi"),
		ev("broker.tool_call.failed", "call:ghi via:mcp"),
	}
	f := New(DefaultConfig()).Score(events)
	if len(f) != 1 {
		t.Fatalf("findings: %+v", f)
	}
	got := map[string]int{}
	for _, s := range f[0].Signals {
		got[s.Name] = s.Count
		if s.Attack == "" || s.Theme == "" {
			t.Errorf("%s carries no classification", s.Name)
		}
	}
	want := map[string]int{"command_blocked": 1, "agent_limits": 1, "result_redacted": 1, "first_use": 1, "tool_failed": 1}
	for name, n := range want {
		if got[name] != n {
			t.Errorf("%s counted %d, want %d (all: %v)", name, got[name], n, got)
		}
	}
	if f[0].Score != 25+15+20+6+5 {
		t.Fatalf("score %d", f[0].Score)
	}
}

// Two people refused on one call are two findings (audit of 2026-12-10: the
// once-per-call rule keyed a call without its actor and dropped the second).
func TestACallCountsOncePerActor(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	f := New(DefaultConfig()).Score([]store.AuditEvent{
		{TS: now, Actor: "ann", Action: "broker.approval.refused", Detail: "call:x1"},
		{TS: now, Actor: "bob", Action: "broker.approval.refused", Detail: "call:x1"},
		{TS: now, Actor: "bob", Action: "broker.approval.refused", Detail: "call:x1 via:mcp"},
	})
	if len(f) != 2 || f[0].Score != 25 || f[1].Score != 25 {
		t.Fatalf("findings: %+v", f)
	}
}
