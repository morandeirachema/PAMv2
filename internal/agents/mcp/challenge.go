package mcp

import "strings"

// ScopeError is an upstream refusing a request because the access token
// presented lacks a scope (HTTP 403 with a Bearer challenge whose error is
// insufficient_scope, RFC 6750 §3.1), with the scopes the challenge names
// (Phase 56). The revision has a client acting for a user step up: ask the
// user again for the union of what it had and what the challenge names.
type ScopeError struct{ Scope string }

func (e *ScopeError) Error() string {
	return "mcp: the upstream needs scope " + strings.TrimSpace(e.Scope) + ", which the token presented lacks"
}

// maxChallengeScope bounds the scopes a challenge may name.
const maxChallengeScope = 512

// InsufficientScope reads the WWW-Authenticate values of a refusal: ok when
// a Bearer challenge's error is insufficient_scope, with the scope it names
// ("" when it names none), bounded and cut to the token characters a scope
// may hold.
func InsufficientScope(challenges []string) (scope string, ok bool) {
	for _, h := range challenges {
		params, bearer := bearerParams(h)
		if !bearer || params["error"] != "insufficient_scope" {
			continue
		}
		var out []string
		for _, sc := range strings.Fields(params["scope"]) {
			if validScopeToken(sc) {
				out = append(out, sc)
			}
		}
		scope = strings.Join(out, " ")
		if len(scope) > maxChallengeScope {
			scope = ""
		}
		return scope, true
	}
	return "", false
}

// validScopeToken is RFC 6749 §3.3: printable ASCII but space, `"` and `\`.
func validScopeToken(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return s != ""
}

// bearerParams parses one challenge, `Bearer k=v, k="v", …`, into its
// auth-params (RFC 9110 §11.6.1). A quoted value may hold commas and escaped
// characters; a challenge of another scheme is not a Bearer one.
func bearerParams(h string) (map[string]string, bool) {
	h = strings.TrimSpace(h)
	scheme, rest, _ := strings.Cut(h, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return nil, false
	}
	params := map[string]string{}
	for {
		rest = strings.TrimLeft(rest, " \t,")
		if rest == "" {
			return params, true
		}
		eq := strings.IndexByte(rest, '=')
		if eq <= 0 {
			return params, true
		}
		key := strings.ToLower(strings.TrimSpace(rest[:eq]))
		rest = strings.TrimLeft(rest[eq+1:], " \t")
		var val string
		if strings.HasPrefix(rest, `"`) {
			var b strings.Builder
			i := 1
			for ; i < len(rest) && rest[i] != '"'; i++ {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				b.WriteByte(rest[i])
			}
			val, rest = b.String(), rest[min(i+1, len(rest)):]
		} else {
			end := strings.IndexAny(rest, ", \t")
			if end < 0 {
				end = len(rest)
			}
			val, rest = rest[:end], rest[end:]
		}
		if _, dup := params[key]; !dup {
			params[key] = val
		}
	}
}
