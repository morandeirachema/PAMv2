package jwtid

import (
	"encoding/json"
	"strings"
	"unicode"
)

// Phase 62 — typed tokens. An issuer signs many things with the same keys: a
// Security Event Token, a workload identity token and its proof, a
// transaction token, an identity assertion grant, a client assertion, a
// logout token. Each says what it is in its header (`typ`), and each is for
// somebody other than an MCP server's front door to read. A bearer there is
// an access token: untyped (most issuers still mint them so), `JWT`, `JOSE`
// (a JWT-SVID may say either) or `at+jwt` (RFC 9068).

// mediaType is a `typ` as it is compared: without the `application/` prefix
// a sender may leave out, and whatever its case (RFC 7515 §4.1.9).
func mediaType(typ string) string {
	return strings.TrimPrefix(strings.ToLower(typ), "application/")
}

// bearerType reports whether a token of this type is one the front door
// reads. An allow-list: a type nobody has registered yet is refused with the
// ones this was written against.
func bearerType(typ string) bool {
	switch mediaType(typ) {
	case "", "jwt", "jose", "at+jwt":
		return true
	}
	return false
}

// present reports whether a claim is carried at all: JSON null is the absence
// of the claim.
func present(raw json.RawMessage) bool {
	return len(raw) > 0 && string(raw) != "null"
}

// Printable renders something an unverified token said for a refusal's
// message: bounded, and without the control characters that would break the
// line of the log it ends on.
func Printable(s string, max int) string {
	s = strings.ToValidUTF8(s, "?")
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}
