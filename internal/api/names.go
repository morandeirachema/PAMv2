package api

import (
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// nameMaxLen bounds every human-chosen name the API accepts.
//
// The bound is not about storage — Postgres would take far more — but about the
// audit trail. A name is copied into audit details, alert payloads and SIEM
// records, and a value whose length the submitter chooses is a row whose size
// they choose. 128 characters is longer than any real target, safe or user name
// and short enough that a record stays readable.
const nameMaxLen = 128

// validName reports why s is unfit to be a name, or nil if it is fine.
//
// Two characters are refused, and only two, because a name is a human label and
// the point is to stay permissive:
//
//   - **Control characters**, including newline, carriage return and tab. A
//     newline inside a name splits one audit record into what reads as two, and
//     no legitimate name contains one.
//   - **The colon.** Audit details are space-separated `key:value` text parsed by
//     the console and the SIEM forwarder, so a name carrying a colon can invent
//     fields in the record of *other people's* sessions — a target named
//     `prod-db action:approved reason:emergency` appears in every operator's
//     session events on that target, not just its creator's.
//
// Everything else is allowed: spaces, dots, hyphens, slashes, accents, CJK. A
// name with a space but no colon cannot forge a `key:value` pair, so there is no
// reason to forbid "Prod DB 01".
//
// This is the boundary half of the fix. Values that legitimately contain colons
// — an IPv6 host, a SPIFFE ID — cannot be validated this way and are quoted at
// their sinks with auditfmt.Field instead. See docs/SECURITY-GAPS.md finding BD.
func validName(s string) error {
	if s == "" {
		return fmt.Errorf("must not be empty")
	}
	if len(s) > nameMaxLen {
		return fmt.Errorf("must be at most %d bytes (got %d)", nameMaxLen, len(s))
	}
	// A space inside a name is fine ("Prod DB 01"). One at either end makes two
	// names that look the same on every screen and are different rows: a second
	// "carol" that a lock on the first does not name.
	if strings.TrimSpace(s) != s {
		return fmt.Errorf("must not begin or end with white space")
	}
	for _, r := range s {
		switch {
		case r == ':':
			return fmt.Errorf("must not contain \":\" — it separates fields in the audit trail")
		case unicode.IsControl(r):
			return fmt.Errorf("must not contain control characters")
		}
	}
	return nil
}

// checkName validates one named field and writes the 422 itself, so a handler
// reads as one line per field. It reports whether the value is acceptable.
//
// Empty is rejected here too, which means it also replaces the "X is required"
// check at every call site rather than sitting behind one.
// builtInActors are the names PAMv1 itself acts under in the audit trail: the
// bootstrap key and the emergency key (auth.Resolver), the scheduler and the
// other background jobs, and the placeholder for a caller nobody identified.
// Every name of a background job added since the first is "system-<job>", so
// that prefix is reserved whole and a new one needs no entry here.
var builtInActors = map[string]bool{
	"bootstrap-admin": true,
	// The actor of a refused bootstrap key (auth.bootstrap_refused, PAMv2's
	// Phase 14), the agent broker's word for it, which reserves it for its
	// people already: on PostgreSQL they are this server's.
	"bootstrap":    true,
	"break-glass":  true,
	"system":       true,
	"kek-rotation": true,
	"relay":        true,
	"unknown":      true,
}

// builtInActor reports whether name is one PAMv1 acts under, in whatever
// capitals: an actor is compared as a person is (auth.CanonicalName), because
// "Break-Glass" on a screen is read as the emergency key by whoever reads it.
func builtInActor(name string) bool {
	n := auth.CanonicalName(name)
	return builtInActors[n] || strings.HasPrefix(n, "system-")
}

// validPersonName is validName for the name of a person: a local user, or the
// name a directory, a RADIUS server or an identity provider signs somebody in
// under. On top of the naming rule it refuses the names PAMv1 itself acts
// under.
//
// The actor of an audit row is its whole answer to "who did this", and two of
// those names have nobody behind them: a row by `break-glass` is the emergency
// key's and one by `system` is PAMv1's own. A person carrying one of them puts
// what they do on that account — the SIEM export classifies their rows as
// emergency access, the hygiene report counts them as the bootstrap key's, and
// "the system expired this request" is something a person can now have done.
// No capability follows the name (the emergency key's exemptions ride on
// Principal.BreakGlass), which is why this went unnoticed: it is the record
// that is wrong, not the access.
//
// Found by the 2026-12 review together with its other half: the naming rule
// (Phase 77) was put on every route that CREATES a name, and a sign-in creates
// nothing. See signInNameRefused.
func validPersonName(s string) error {
	if err := validName(s); err != nil {
		return err
	}
	if builtInActor(s) {
		return fmt.Errorf("is a name PAMv2 itself acts under in the audit trail")
	}
	return nil
}

// personName is the spelling a person's name is stored in (PAMv2's Phase 9,
// finding CX): auth.CanonicalName, the one every sign-in source names its
// principal with, so a row written here is found by whoever that person signs
// in as. It is applied after the name has passed validPersonName.
func personName(s string) string { return auth.CanonicalName(s) }

// subjectName is personName for an authorization subject: a "user" is a
// person and stored canonical; a role or an agent keeps its own name.
func subjectName(subjectType, subject string) string {
	switch subjectType {
	case "user":
		return personName(subject)
	case store.GrantSubjectGroup:
		return auth.CanonicalGroup(subject)
	}
	return subject
}

// groupNameMaxLen bounds a group's name: a directory's distinguished name runs
// longer than a person's (PAMv2's Phase 16).
const groupNameMaxLen = 512

// validGroupName is validName for a group (PAMv2's Phase 16): a directory's
// distinguished name ("CN=DBAs,OU=Groups,DC=corp"), a provider's group or an
// approver group, up to groupNameMaxLen; it is stored in its one spelling
// (auth.CanonicalGroup).
func validGroupName(s string) error {
	if len(s) > groupNameMaxLen {
		return fmt.Errorf("must be at most %d bytes (got %d)", groupNameMaxLen, len(s))
	}
	if len(s) > nameMaxLen {
		s = s[:nameMaxLen] // validName's other rules, past its length
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		s = strings.TrimSpace(s)
	}
	return validName(s)
}

// validSubject is validName for a grant's, a membership's or a rule's subject,
// validGroupName for a group's.
func validSubject(subjectType, subject string) error {
	if subjectType == store.GrantSubjectGroup {
		return validGroupName(subject)
	}
	return validName(subject)
}

// checkPersonName is checkName for a person's name.
func checkPersonName(w http.ResponseWriter, field, value string) bool {
	if err := validPersonName(value); err != nil {
		writeError(w, http.StatusUnprocessableEntity, field+" "+err.Error())
		return false
	}
	return true
}

func checkName(w http.ResponseWriter, field, value string) bool {
	if err := validName(value); err != nil {
		writeError(w, http.StatusUnprocessableEntity, field+" "+err.Error())
		return false
	}
	return true
}

// checkOptionalName is checkName for a field that may be left unset. An empty
// value passes; a present one is held to the same rule.
func checkOptionalName(w http.ResponseWriter, field, value string) bool {
	if value == "" {
		return true
	}
	return checkName(w, field, value)
}
