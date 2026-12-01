package store

// connectreason.go answers one question in one place (Phase 301): **must a
// session to this target begin with a typed justification, and is this text
// one?** Every door that opens a session asks it the same way, so no door can
// hold a looser idea of what a reason is.
//
// An access REQUEST has carried a reason since Phase 21, and a checkout takes
// one. A session to a target that needs no approval started with none: the
// trail said who connected to what and when, and nothing about why — the one
// field an incident reviewer cannot reconstruct afterwards.

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ConnectReasonMin and ConnectReasonMax bound a justification, in characters.
// Eight is the floor BeyondTrust's equivalent control uses and is about the
// shortest thing that is a reason rather than a keystroke ("ticket 1" fits;
// "x" does not). The ceiling keeps a pasted document out of an audit row.
const (
	ConnectReasonMin = 8
	ConnectReasonMax = 500
)

// ErrConnectReason is what CleanConnectReason returns for text that is not a
// justification: empty, too short, or too long.
var ErrConnectReason = errors.New("a justification is required")

// EffectiveConnectReason reports whether a session to t must begin with a
// justification: the deployment requires one everywhere, or the target does.
// Strictest wins — a target cannot switch off what the deployment requires.
func EffectiveConnectReason(t *Target, global bool) bool {
	return global || (t != nil && t.RequireReason)
}

// CleanConnectReason returns the justification as it will be recorded —
// control characters dropped, runs of whitespace collapsed, trimmed — or
// ErrConnectReason (wrapped, with the bound that failed) when what is left is
// not one. It does not judge whether the reason is a GOOD one; nothing can.
// It makes the operator say something, and makes that something legible.
func CleanConnectReason(s string) (string, error) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			b.WriteByte(' ')
		case unicode.IsControl(r) || r == utf8.RuneError:
			// dropped: a justification is read by people, in a trail and on
			// a terminal-style screen
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	n := utf8.RuneCountInString(out)
	switch {
	case n < ConnectReasonMin:
		return "", fmt.Errorf("%w: at least %d characters", ErrConnectReason, ConnectReasonMin)
	case n > ConnectReasonMax:
		return "", fmt.Errorf("%w: at most %d characters", ErrConnectReason, ConnectReasonMax)
	}
	return out, nil
}
