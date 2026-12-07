package api

import (
	"net/http"
	"strings"
)

// bearerToken extracts a Bearer token from the Authorization header.
func bearerToken(r *http.Request) string {
	const p = "Bearer "
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, p) {
		return strings.TrimSpace(h[len(p):])
	}
	// RFC 9449 §7.1 gives a sender-constrained token its own scheme, and a client
	// library that implements DPoP sends `Authorization: DPoP <token>`. The token
	// is the same string either way; refusing the scheme would mean every bound
	// client had to lie about what it is holding. Which scheme was used is NOT
	// consulted for anything — the `cnf` claim inside the token, not a header
	// word the caller chose, is what decides whether a proof is demanded.
	const d = "DPoP "
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, d) {
		return strings.TrimSpace(h[len(d):])
	}
	return ""
}
