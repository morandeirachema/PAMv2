// Package ocsf maps PAMv2's audit events to the Open Cybersecurity Schema
// Framework (OCSF) so the trail can be forwarded to a SIEM in a vendor-neutral
// shape: the one mapping for both programs since PAMv2's Phase 6, which
// classifies the agent broker's actions as it classifies the server's. It is a faithful SUBSET: routine actions become API Activity
// events (class 6003, category 6) and security-relevant ones — denials, blocked
// commands, break-glass, flagged risk — become Detection Findings (class 2004,
// category 2). The mapping is a pure, table-driven function so it is unit-tested
// without any I/O.
//
// Reference: https://schema.ocsf.io/ (API Activity 6003, Detection Finding 2004).
package ocsf

import (
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/analytics"
	"github.com/morandeirachema/pamv2/internal/store"
)

// OCSF category and class identifiers used by this mapping.
const (
	CategoryFindings            = 2
	CategoryApplicationActivity = 6
	ClassDetectionFinding       = 2004
	ClassAPIActivity            = 6003

	// SchemaVersion is the OCSF schema version this output targets.
	SchemaVersion = "1.3.0"
)

// findingActions are audit actions surfaced as OCSF Detection Findings rather
// than routine API Activity: authorization failures, blocked commands,
// emergency access, and behavioral risk flags. Matched by exact action or, for
// the families below, by prefix.
//
// Every name here must be one the code can actually emit, or the rule built on
// it can never fire. `proxy.auth_rate_limited` sat here for a week after Phase
// 52e stopped appending it (both proxies log without auditing on the throttle
// branch, so a flood cannot amplify into the audit trail) — a classification for
// an event that no longer exists, which reads to a SIEM author as coverage.
// `breakglass.unseal_failed` was the mirror image: emitted, and classified
// nowhere.
var findingExact = map[string]bool{
	"authz.denied": true, "access.denied": true, "session.denied": true,
	"terminal.refused": true, "terminal.denied": true, // Phase 254: the in-portal terminal's own refusals
	"session.error": true, "db.session.denied": true, "db.session.error": true,
	"web.session.denied": true, "web.session.error": true, // PAMv2's Phase 30
	"command.blocked": true, "login.failed": true, "proxy.auth_failed": true,
	"credential.decrypt_failed": true, "breakglass.unseal_failed": true,
	"access.ticket_rejected": true, "access.decision_denied": true,
	"broker.tool_call.denied": true, "broker.approval.refused": true,
	"app.secret_denied": true, "session.revoked": true, "session.killed": true,
	// Agent containment (Phase 159): a quarantined or suspended agent identity
	// that is still knocking (internal/api/broker_handlers.go). It needs an
	// entry because `_refused` is not a suffix rule at all — unlike
	// `agent.disable.failed`, which the dotted `.failed` suffix rule in
	// isFinding now covers on its own and which therefore deliberately does NOT
	// appear here. Entries that duplicate a suffix rule are not free: they are a
	// second place to keep in step, and `broker.tool_call.failed` is left out
	// for the same reason.
	"agent.quarantine_refused": true,
	// Agent admission (Phases 174, 176). A refusal of an identity that HAS
	// authenticated, which no suffix rule reaches: `agent.not_enrolled` ends in
	// neither `_denied` nor `_failed`. (`broker.approval.four_eyes_unverified`
	// was here too; only this server's own broker wrote it, and that broker
	// gave way to the agent broker in PAMv2's Phase 5.)
	//
	// `agent.posture_denied` is deliberately absent: the `_denied` suffix rule
	// covers it, and a duplicate entry here is a second place to keep in step.
	"agent.not_enrolled": true,
	// Five refusals the new coverage guard found on its first run (Phase 185),
	// none of them new code — they have been exporting as routine API Activity
	// since the phases that introduced them, because `_refused`/`.blocked` are
	// not suffix rules and nobody added the exact entry:
	//
	//   broker.token.refused  a delegated-token mint refused (57) — a stream of
	//                         these is an agent probing what it may delegate
	//   forward.refused       an `ssh -L` to a host other than the connected one
	//                         (141) — the SSRF pivot that gate exists to stop
	//   k8s.refused           a brokered Kubernetes operation refused (155)
	//   winrm.refused         a WinRM command refused by command control (16/38)
	//   sftp.blocked          a file transfer stopped by policy (32/92)
	//
	// Each is a refusal of an already-authenticated party, which is exactly what
	// `command.blocked` — classified since Phase 27 — is.
	"broker.token.refused": true,
	"forward.refused":      true,
	"k8s.refused":          true,
	"winrm.refused":        true,
	"sftp.blocked":         true,
	// The graphical viewers' refusals and transfer blocks (Phases 52c, 280),
	// the RDP/VNC twins of terminal.refused and sftp.blocked. Until the
	// 2026-10-17 audit both were built as name+".refused" at runtime, which
	// the literal scan behind TestRefusalShapedActionsAreClassified cannot
	// see, so they exported as routine activity.
	"rdp.refused": true, "vnc.refused": true,
	"rdp.transfer_blocked": true, "vnc.transfer_blocked": true,
	// A file an ICAP server judged infected (sftp.icap_flagged, the SFTP leg of
	// Phase 280's scanning) and a session a restriction rule ended
	// (restriction.killed, Phase 275, the peer of probe.process_killed):
	// enforcement verdicts a detection rule wants. restriction.notified stays
	// routine, because a notify rule only reports.
	"sftp.icap_flagged": true, "restriction.killed": true,
	// Endpoint agents and session probes (Phases 153, 266). The two kinds
	// refusing each other's request (`endpoint_agent.refused`, `probe.refused`)
	// is an authenticated agent-class key asking for what its row does not
	// allow — a stolen or misregistered key probing, in the SIEM's terms. A
	// probe's enforcements are findings the way `command.blocked` is: a
	// process ended by a rule or a connection cut inside a brokered desktop
	// session is precisely the row a detection rule wants; `kill_failed` is
	// an enforcement that could NOT run (the process outlived the rule), and
	// an administrator's `kill_refused` the same from the other side.
	"endpoint_agent.refused":   true,
	"probe.refused":            true,
	"probe.error":              true,
	"probe.process_killed":     true,
	"probe.connection_blocked": true,
	"probe.command_killed":     true,
	"probe.kill_failed":        true,
	"probe.kill_refused":       true,
	// Phase 315: a shared-secret group's rotation stopped before anything
	// changed (a member out of sync, checked out, or unrotatable). `_refused`
	// has no suffix rule, so it is named.
	"credential.group_rotate_refused": true,
	// Finding FU: a secret given for an account that its host did not take, or
	// that PAMv2 would not vault. Repeated, it is somebody guessing.
	"credential.set_secret_refused": true,
	"probe.rule_notified":           true, // Phase 271: a notify rule matched — the row a detection rule wants
	// Phase 272: a target presenting a host key other than the one pinned is
	// the man-in-the-middle signal itself; a strict-mode refusal of an
	// unpinned target is a refusal of an authenticated operator's session.
	"target.hostkey_mismatch": true,
	"target.hostkey_unknown":  true,
	// Phase 283: an attempt to purge recordings with an archive this
	// deployment never exported — a forged or foreign manifest naming
	// evidence to delete. Refused, and exactly what a detection rule wants.
	"recording.purge_refused": true,
	// The agent broker's own (PAMv2's Phase 6: one mapping for both programs).
	"agent.budget_exhausted":       true,
	"agent.first_use":              true,
	"agent.rate_limited":           true,
	"agent.suspended":              true,
	"approval.backchannel_refused": true,
	"approval.link_refused":        true,
	"auth.bootstrap_refused":       true,
	"auth.denied":                  true,
	"auth.dpop_refused":            true,
	"auth.insufficient_scope":      true,
	"broker.approval.denied":       true,
	"broker.tool_call.stopped":     true,
	"credential.rotation_failed":   true,
	"db.role_drop_failed":          true,
	"http.blocked":                 true,
	"k8s.blocked":                  true,
	"oauth.login_failed":           true,
	"oauth.login_refused":          true,
	"oauth.scope_challenged":       true,
	"policy.budget_exhausted":      true,
	"policy.monitor_matched":       true,
	"policy.pdp_denied":            true,
	"policy.pdp_unreachable":       true,
	"siem.export_failed":           true,
	"upstream.pin_failed":          true,
	"upstream.tools_drifted":       true,
	// The trail no longer reaches a checkpoint exported from it (PAMv2's
	// Phase 25): rows are missing from its end. Neither denied nor failed,
	// and the one row of the export a detection rule is for.
	"audit.checkpoint_unreached": true,
	// Just-in-time directory groups (PAMv2's Phase 33): a member of a group
	// PAMv2 manages that it did not put there, one it put there taken out
	// by somebody else or no longer listed, and an approved membership that
	// was not made.
	"directory.group_member_outside":  true,
	"directory.group_removed_outside": true,
	"directory.group_member_unseen":   true,
	"directory.group_add_refused":     true,
}

// isFinding reports whether an action maps to a Detection Finding.
func isFinding(action string) bool {
	if findingExact[action] {
		return true
	}
	switch {
	case strings.HasPrefix(action, "breakglass."),
		strings.HasPrefix(action, "analytics.risk"),
		strings.HasPrefix(action, "analytics.auto"):
		return true
	}
	// Denial and failure suffixes, matched with EITHER separator. PAMv1's action
	// vocabulary genuinely uses both — `proxy.auth_failed`, where the outcome is
	// part of one compound verb, and `agent.disable.failed`, where the outcome is
	// its own dotted segment — so a rule that recognised only one of them was
	// always going to lose events. It did: this code required an underscore, and
	// `agent.disable.failed` (an agent suspension that did not stick while
	// offboarding its owner) was emitted as routine API Activity rather than a
	// finding, for exactly as long as nobody noticed the separator.
	//
	// The separator stays REQUIRED. Matching a bare "denied"/"failed" ending
	// would be looser than it looks — any future action whose last word merely
	// finishes in those letters would silently become a Detection Finding, which
	// is the same class of quiet mistake in the other direction.
	//
	// `broker.tool_call.failed` (internal/broker, Phase 161) is one of the names
	// this covers, which is why it is not listed in findingExact above.
	switch {
	case strings.HasSuffix(action, "_denied"), strings.HasSuffix(action, ".denied"),
		strings.HasSuffix(action, "_failed"), strings.HasSuffix(action, ".failed"),
		// The agent broker's suffixes (PAMv2's Phase 6).
		strings.HasSuffix(action, ".refused"), strings.HasSuffix(action, ".blocked"):
		return true
	}
	return false
}

// IsFinding reports whether an action maps to a Detection Finding.
func IsFinding(action string) bool { return isFinding(action) }

// activityExact is the activity of actions whose verb does not say it: the
// agent broker's (PAMv2's Phase 6).
var activityExact = map[string]int{
	"delegation.issued":          1,
	"delegation.revoked":         4,
	"delegation.expired":         4,
	"approval.links_issued":      1,
	"approval.backchannel_asked": 1,
	"approval.backchannel_ended": 4,
	"audit.export":               2,
	"oauth.login_started":        1,
	"oauth.login_completed":      1,
	"oauth.login_expired":        4,
	"user.subject_bound":         1,
	"user.subject_unbound":       4,
}

// activityID classifies an API-activity action into the OCSF activity ids
// (1 Create, 2 Read, 3 Update, 4 Delete, 99 Other).
func activityID(action string) int {
	if a := activityExact[action]; a != 0 {
		return a
	}
	switch {
	case strings.HasSuffix(action, ".executed"), strings.HasSuffix(action, ".pinned"):
		return 1 // Create: the agent broker's (Phase 6)
	case strings.HasSuffix(action, "_read"):
		return 2 // Read: a person read recorded output
	}
	verb := action
	if i := strings.LastIndex(action, "."); i >= 0 {
		verb = action[i+1:]
	}
	switch {
	case strings.Contains(verb, "create"), strings.Contains(verb, "add"), strings.Contains(verb, "request"), verb == "start":
		return 1
	case strings.Contains(verb, "delete"), strings.Contains(verb, "revoke"), strings.Contains(verb, "remove"), verb == "end", verb == "kill":
		return 4
	case strings.Contains(verb, "reveal"), strings.Contains(verb, "read"), strings.Contains(verb, "list"), strings.Contains(verb, "export"), strings.Contains(verb, "retrieved"), verb == "login", verb == "logout":
		return 2
	case strings.Contains(verb, "rotate"), strings.Contains(verb, "update"), strings.Contains(verb, "reconcile"), strings.Contains(verb, "set"), strings.Contains(verb, "remediate"):
		return 3
	}
	return 99
}

// severityID scores an event on the OCSF severity scale (1 Informational,
// 3 Medium, 4 High, 5 Critical).
// Record is what the mapping reads of an audit row, whichever program wrote it.
type Record struct {
	ID     int64
	TS     time.Time
	Actor  string
	Action string
	Detail string
}

// Product is the program a record came from, as a SIEM sees it: wire strings,
// kept as each program always wrote them.
type Product struct{ Name, Vendor string }

// Server is the server's product, as its exports and stream always named it.
var Server = Product{Name: "PAMv1", Vendor: "PAMv1"}

func severityID(e Record) int {
	switch {
	case e.Actor == "break-glass" || strings.HasPrefix(e.Action, "breakglass."):
		return 4
	case strings.Contains(e.Detail, "level:critical") || strings.Contains(e.Action, "auto_response"):
		return 5
	case strings.HasPrefix(e.Action, "analytics.risk"):
		return 4
	case isFinding(e.Action):
		return 3
	}
	return 1
}

// statusID is OCSF status (1 Success, 2 Failure): a denial/failure/block is a
// failed operation, everything else succeeded.
func statusID(action string) int {
	if isFinding(action) && !strings.HasPrefix(action, "breakglass.") && !strings.HasPrefix(action, "analytics.") {
		return 2
	}
	return 1
}

// FromAudit maps one PAMv1 audit event to an OCSF event object (a JSON-ready
// map). Security-relevant actions become Detection Findings; the rest become API
// Activity. The mapping never invents fields it cannot fill from the event.
func FromAudit(e store.AuditEvent) map[string]any {
	return Map(Record{ID: e.ID, TS: e.TS, Actor: e.Actor, Action: e.Action, Detail: e.Detail}, Server)
}

// Map renders one record as an OCSF event, from product p.
func Map(e Record, p Product) map[string]any {
	finding := isFinding(e.Action)
	classUID, categoryUID, activity := ClassAPIActivity, CategoryApplicationActivity, activityID(e.Action)
	if finding {
		classUID, categoryUID, activity = ClassDetectionFinding, CategoryFindings, 1 // Create (a finding was generated)
	}
	ev := map[string]any{
		"category_uid": categoryUID,
		"class_uid":    classUID,
		"activity_id":  activity,
		"type_uid":     classUID*100 + activity,
		"severity_id":  severityID(e),
		"status_id":    statusID(e.Action),
		"time":         e.TS.UTC().UnixMilli(),
		"message":      e.Detail,
		"actor": map[string]any{
			"user": map[string]any{"name": e.Actor, "type_id": userTypeID(e.Actor)},
		},
		"metadata": map[string]any{
			"uid":         e.ID,
			"version":     SchemaVersion,
			"product":     map[string]any{"name": p.Name, "vendor_name": p.Vendor},
			"labels":      []string{e.Action},
			"logged_time": e.TS.UTC().Format(time.RFC3339Nano),
		},
	}
	if finding {
		info := map[string]any{"title": e.Action, "uid": e.ID, "desc": e.Detail}
		// A risk finding names the signals that raised it, and each signal is
		// evidence of one MITRE ATT&CK technique (Phase 305) — so the SIEM
		// can file the finding under a technique instead of under a string.
		// Only a risk finding gets this: for any other event the technique
		// would be a guess, and this mapping does not guess.
		if attacks := attacksOf(e); len(attacks) > 0 {
			info["attacks"] = attacks
		}
		ev["finding_info"] = info
	} else {
		ev["api"] = map[string]any{
			"operation": e.Action,
			"service":   map[string]any{"name": p.Name},
		}
	}
	return ev
}

// attacksOf builds the OCSF `attacks` array for a risk finding from the
// `signals:` field of its audit detail. Empty for every other event.
func attacksOf(e Record) []map[string]any {
	if e.Action != "analytics.risk_flagged" {
		return nil
	}
	// The LAST ` signals:` in the detail, not the first. The detail begins
	// with the actor's name, and a failed login records whatever name was
	// presented — so a name like "x signals:vault_sweep=1" would otherwise
	// let a stranger choose the technique a SIEM files the finding under.
	// Nothing an actor controls comes after the real field.
	i := strings.LastIndex(e.Detail, " signals:")
	if i < 0 {
		return nil
	}
	summary, _, _ := strings.Cut(e.Detail[i+len(" signals:"):], " ")
	var out []map[string]any
	for _, t := range analytics.TechniquesOf(summary) {
		out = append(out, map[string]any{
			"version":   analytics.AttackVersion,
			"tactic":    map[string]any{"uid": t.TacticID, "name": t.Tactic},
			"technique": map[string]any{"uid": t.ID, "name": t.Name, "src_url": t.Reference},
		})
	}
	return out
}

// userTypeID classifies the actor: 1 System (machine identities), 2 User.
func userTypeID(actor string) int {
	switch {
	case actor == "system" || strings.HasPrefix(actor, "agent") || strings.HasPrefix(actor, "app:"):
		return 1
	}
	return 2
}

// Events maps a slice of audit events to OCSF, preserving order.
func Events(list []store.AuditEvent) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		out = append(out, FromAudit(e))
	}
	return out
}

// MapAll renders records as OCSF events, in the order given, from product p.
func MapAll(list []Record, p Product) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		out = append(out, Map(e, p))
	}
	return out
}
