package session

// auditid.go carries a session's id to the audit trail (Phase 297).
//
// A proxied session has always had an id in the live registry — it is what a
// supervisor watches and kills by — and none in the trail. Its rows
// (`session.start`, an exec, a file transfer, a step-up, the recording stamp,
// `session.end`) were tied together only by actor, target and time, which two
// concurrent sessions on one target share. "Everything this session did" was
// a filter an auditor applied by eye.
//
// The id travels in the context rather than as a parameter on purpose. A
// proxy writes its audit rows from well over a hundred call sites, all
// through one function that already takes the connection's context; putting
// the id there stamps every one of them — including the ones written by code
// that has never heard of sessions — and means a row added next year is
// stamped without anyone remembering to.

import "context"

type auditIDKey struct{}

// NewID mints a session id, for a caller that needs it before the session is
// registered. Pass it to Register in Info.ID.
func NewID() string { return randID() }

// WithID returns a context under which audit rows are stamped with id.
func WithID(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, auditIDKey{}, id)
}

// IDFrom returns the session id ctx carries, or "".
func IDFrom(ctx context.Context) string {
	id, _ := ctx.Value(auditIDKey{}).(string)
	return id
}

// AuditField is the `key:` an audit detail carries the session id under.
const AuditField = "session:"

// AuditDetail returns detail with the session id of ctx appended as its last
// field, or detail unchanged when ctx carries none. Last, so that every
// existing reader of a detail — which looks for its own key, or reads from
// the front — sees exactly what it saw before. A detail that already names a
// session (an invite row naming the session it is for) is left alone: two
// `session:` fields would make the row ambiguous about which is meant.
func AuditDetail(ctx context.Context, detail string) string {
	id := IDFrom(ctx)
	if id == "" || hasField(detail, AuditField) {
		return detail
	}
	if detail == "" {
		return AuditField + id
	}
	return detail + " " + AuditField + id
}

// sessionField walks an audit detail the way it is written — space-separated
// `key:value` fields, where a value may be a Go-quoted string that itself
// contains spaces and colons — and returns the value of its LAST top-level
// `session:` field, unquoted, and whether there is one.
//
// "Top-level" is the point. An operator-typed value (a command, a path) is
// always written quoted, so a `session:<id>` typed inside one is part of that
// value and is skipped here, not read as a field: a row cannot be made to
// look as if it belonged to somebody else's session by typing that session's
// id into a command.
func sessionField(detail string) (string, bool) {
	value, found := "", false
	for i := 0; i < len(detail); {
		for i < len(detail) && detail[i] == ' ' {
			i++
		}
		start := i
		// The key runs to the first colon, space or end.
		for i < len(detail) && detail[i] != ':' && detail[i] != ' ' {
			i++
		}
		isSession := i < len(detail) && detail[i] == ':' && detail[start:i+1] == AuditField
		if i < len(detail) && detail[i] == ':' {
			i++
		}
		vstart := i
		if i < len(detail) && detail[i] == '"' {
			// A quoted value: to the closing quote, honouring backslashes.
			i++
			for i < len(detail) && detail[i] != '"' {
				if detail[i] == '\\' && i+1 < len(detail) {
					i++
				}
				i++
			}
			if isSession && i < len(detail) {
				value, found = detail[vstart+1:i], true
			}
			if i < len(detail) {
				i++ // the closing quote
			}
			// Anything glued on after the closing quote belongs to this field.
			for i < len(detail) && detail[i] != ' ' {
				i++
			}
			continue
		}
		for i < len(detail) && detail[i] != ' ' {
			i++
		}
		if isSession {
			value, found = detail[vstart:i], true
		}
	}
	return value, found
}

// hasField reports whether detail already holds a top-level session field.
func hasField(detail, _ string) bool {
	_, ok := sessionField(detail)
	return ok
}

// AuditIDOf extracts the session id from an audit detail, or "". It reads the
// last top-level `session:` field — where AuditDetail writes it — and accepts
// the quoted form the supervisory API rows use (`session:"ab12…"`).
func AuditIDOf(detail string) string {
	v, _ := sessionField(detail)
	return v
}
