package store

import (
	"context"
	"regexp"
	"strings"
	"time"
)

// The record searched (PAMv2's Phase 17): one row per person's session and per
// agent's run, kept as the trail is written, so a search of what happened reads
// the index and not the trail from its start. People's sessions and agents'
// runs answer the same query and show in one list.

// Kinds of an indexed session.
const (
	SessionKindPerson = "person"
	SessionKindAgent  = "agent"
)

// Outcomes of an indexed session.
const (
	OutcomeOpen     = "open"     // a person's session that has not ended
	OutcomeEnded    = "ended"    // a person's session that ended
	OutcomeRefused  = "refused"  // a person's connection the gateway refused
	OutcomeExecuted = "executed" // an agent's run, every decided call ran
	OutcomeDenied   = "denied"   // an agent's run with a call refused
	OutcomeFailed   = "failed"   // an agent's run with a call that failed
)

// SessionRecord is one indexed session: a person's at a door of the gateway,
// or an agent's run at the agents' door.
type SessionRecord struct {
	ID       int64  `json:"id"`
	Kind     string `json:"kind"`  // SessionKindPerson | SessionKindAgent
	Actor    string `json:"actor"` // the person, or the agent
	Target   string `json:"target,omitempty"`
	Protocol string `json:"protocol"` // ssh, rdp, vnc, postgres, mssql, telnet, winrm…, or mcp for a run
	// Run is an agent's MCP session, the run's key; empty for a person.
	Run       string     `json:"run,omitempty"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	Outcome   string     `json:"outcome"`
	Recorded  bool       `json:"recorded"`
	// Calls counts a run's decided calls; 0 for a person.
	Calls int `json:"calls,omitempty"`
	// FirstEventID and LastEventID are the trail rows it was indexed from.
	FirstEventID int64 `json:"first_event_id"`
	LastEventID  int64 `json:"last_event_id"`
}

// SessionQuery filters a search of the index; zero values match everything.
// Results are newest first; Before pages (the ID of the last record seen).
type SessionQuery struct {
	Kind     string
	Actor    string
	Target   string
	Protocol string
	Outcome  string
	Recorded *bool
	From, To time.Time // a session overlapping the window
	Before   int64
	Limit    int
}

// MaxSessionPage bounds one page of a search.
const MaxSessionPage = 500

// SessionIndexStore keeps the index of sessions and runs.
type SessionIndexStore interface {
	// SearchSessions answers a query, newest first.
	SearchSessions(ctx context.Context, q SessionQuery) ([]SessionRecord, error)
}

// SessionChangeKind says what a trail row does to the index.
type SessionChangeKind int

// What a trail row can do to the index.
const (
	ChangeNone    SessionChangeKind = iota
	ChangeOpen                      // a person's session started
	ChangeClose                     // the person's latest open session for the target ended
	ChangeRecord                    // the person's latest session for the target has a recording
	ChangeRefused                   // a person's connection was refused: a closed record of its own
	ChangeCall                      // an agent's call was decided, in its run
)

// SessionChange is what one trail row does to the index (SessionChangeOf).
type SessionChange struct {
	Kind     SessionChangeKind
	Actor    string
	Target   string
	Protocol string
	Run      string
	Outcome  string // a call's: executed, denied, failed
	At       time.Time
	EventID  int64
}

var (
	targetFieldRE   = regexp.MustCompile(`(?:^| )target:("(?:[^"\\]|\\.)*"|[^\s]+)`)
	protocolFieldRE = regexp.MustCompile(`(?:^| )protocol:([a-z0-9_-]+)`)
	sessionFieldRE  = regexp.MustCompile(`(?:^| )session:("(?:[^"\\]|\\.)*"|[^\s]+)`)
	statusFieldRE   = regexp.MustCompile(`(?:^| )status:([a-z_]+)`)
)

func field(re *regexp.Regexp, detail string) string {
	m := re.FindStringSubmatch(detail)
	if m == nil {
		return ""
	}
	return strings.Trim(m[1], `"`)
}

// SessionChangeOf is the one reading of a trail row for the index, used by
// every store as rows are written and by the build of the index from a trail
// written before it (PAMv2's Phase 17).
func SessionChangeOf(ev AuditEvent) SessionChange {
	c := SessionChange{Actor: ev.Actor, At: ev.TS, EventID: ev.ID, Target: field(targetFieldRE, ev.Detail)}
	proto := field(protocolFieldRE, ev.Detail)
	switch ev.Action {
	case "session.start", "db.session.start", "rdp.connect", "web.session.start":
		if c.Target == "" {
			return SessionChange{}
		}
		c.Kind = ChangeOpen
		switch {
		case proto != "":
			c.Protocol = proto
		case ev.Action == "rdp.connect":
			c.Protocol = "rdp"
		case ev.Action == "web.session.start":
			c.Protocol = "web" // PAMv2's Phase 30
		case ev.Action == "db.session.start" && strings.Contains(ev.Detail, "via:mssql"):
			c.Protocol = "mssql"
		case ev.Action == "db.session.start" && strings.Contains(ev.Detail, "via:mysql"):
			c.Protocol = "mysql"
		case ev.Action == "db.session.start":
			c.Protocol = "postgres"
		default:
			c.Protocol = "ssh"
		}
	case "session.end", "db.session.end", "rdp.end", "web.session.end":
		if c.Target == "" {
			return SessionChange{}
		}
		c.Kind = ChangeClose
	case "session.record", "rdp.record", "vnc.record":
		if c.Target == "" {
			return SessionChange{}
		}
		c.Kind = ChangeRecord
	case "session.denied", "access.denied":
		// The gateway's own refusals of a target (fixed in v0.3.1): the SSH
		// gateway, which brokers ssh, tcp, winrm and telnet targets, and the
		// in-portal viewer write session.denied with the target and its
		// protocol; access.denied is a refused connection only where it
		// carries a protocol (elsewhere it is a refused request, not a
		// session). A refusal of an agent's call is its run's, not here.
		if c.Target == "" || strings.Contains(ev.Detail, "via:agent-broker") || (ev.Action == "access.denied" && proto == "") {
			return SessionChange{}
		}
		c.Kind, c.Protocol = ChangeRefused, proto
		if c.Protocol == "" {
			c.Protocol = "ssh" // a row written before the protocol was
		}
	case "db.session.denied", "rdp.refused", "vnc.refused":
		if c.Target == "" {
			return SessionChange{}
		}
		c.Kind, c.Protocol = ChangeRefused, proto
		switch {
		case c.Protocol != "":
		case strings.HasPrefix(ev.Action, "rdp"):
			c.Protocol = "rdp"
		case strings.HasPrefix(ev.Action, "vnc"):
			c.Protocol = "vnc"
		default:
			c.Protocol = "postgres"
		}
	default:
		if !strings.HasPrefix(ev.Action, "broker.tool_call.") {
			return SessionChange{}
		}
		run := ev.SessionID
		if run == "" {
			run = field(sessionFieldRE, ev.Detail)
		}
		// A call is counted once: on the row that carries its run, not on the
		// chain's twin of it, and when it is decided, not when requested.
		status := strings.TrimPrefix(ev.Action, "broker.tool_call.")
		if run == "" || status == "requested" || !strings.Contains(ev.Detail, "status:") {
			return SessionChange{}
		}
		if s := field(statusFieldRE, ev.Detail); s != "" {
			status = s
		}
		c.Kind, c.Run, c.Protocol, c.Target = ChangeCall, run, "mcp", ""
		switch status {
		case "executed":
			c.Outcome = OutcomeExecuted
		case "failed", "error":
			c.Outcome = OutcomeFailed
		default:
			c.Outcome = OutcomeDenied // denied, stopped, refused, budget, rate…
		}
	}
	return c
}

// worse is the outcome of a run after one more call: a refusal outweighs a
// failure, which outweighs a run that only ran.
func worse(a, b string) string {
	rank := map[string]int{"": 0, OutcomeExecuted: 1, OutcomeFailed: 2, OutcomeDenied: 3}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// ApplyCall folds one decided call into a run's record.
func ApplyCall(r *SessionRecord, c SessionChange) {
	r.Calls++
	r.Outcome = worse(r.Outcome, c.Outcome)
	at := c.At
	r.EndedAt = &at
	r.LastEventID = c.EventID
}

// Matches reports whether r answers q (the memory store's search; PostgreSQL
// answers the same query in SQL, held equal by the store contract).
func (q SessionQuery) Matches(r SessionRecord) bool {
	switch {
	case q.Kind != "" && r.Kind != q.Kind,
		q.Actor != "" && !strings.EqualFold(r.Actor, q.Actor),
		q.Target != "" && !strings.EqualFold(r.Target, q.Target),
		q.Protocol != "" && r.Protocol != q.Protocol,
		q.Outcome != "" && r.Outcome != q.Outcome,
		q.Recorded != nil && r.Recorded != *q.Recorded,
		q.Before > 0 && r.ID >= q.Before:
		return false
	}
	if !q.To.IsZero() && !r.StartedAt.Before(q.To) {
		return false
	}
	if !q.From.IsZero() && r.EndedAt != nil && r.EndedAt.Before(q.From) {
		return false
	}
	return true
}

// SessionPageLimit is a query's limit within [1, MaxSessionPage].
func SessionPageLimit(n int) int {
	if n <= 0 {
		return 50
	}
	if n > MaxSessionPage {
		return MaxSessionPage
	}
	return n
}

// AuditQuery filters the audit list (PAMv2's Phase 17); zero values match
// everything. Results are newest first; BeforeID pages.
type AuditQuery struct {
	Actor        string
	Action       string // exact, or a prefix ending in "*"
	Since, Until time.Time
	BeforeID     int64
	Limit        int
}

// Matches reports whether ev answers q (the memory store's query).
func (q AuditQuery) Matches(ev AuditEvent) bool {
	switch {
	case q.Actor != "" && !strings.EqualFold(ev.Actor, q.Actor),
		q.BeforeID > 0 && ev.ID >= q.BeforeID,
		!q.Since.IsZero() && ev.TS.Before(q.Since),
		!q.Until.IsZero() && !ev.TS.Before(q.Until):
		return false
	}
	if p, ok := strings.CutSuffix(q.Action, "*"); ok {
		return strings.HasPrefix(ev.Action, p)
	}
	return q.Action == "" || ev.Action == q.Action
}
