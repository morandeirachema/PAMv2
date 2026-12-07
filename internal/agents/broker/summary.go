package broker

import (
	"encoding/json"
	"strings"
)

// SummaryArgs reads the `args:{…}` summary a chain row carries back into the
// call's arguments (Phase 59): each key, and its value as the call held it.
// A string is decoded ("prd"); anything else is kept as the JSON it was (a
// number, a list, an object), and so is a value the summary cut at 160 runes.
// The summary is what argsSummary writes: `{"key"="<json>",…}`, each side a
// Field, and at most a `…+N` marker for the keys it left out. A malformed
// tail ends the parse and what was read so far is returned.
func SummaryArgs(summary string) map[string]string {
	out := map[string]string{}
	s := strings.TrimSpace(summary)
	if len(s) < 2 || s[0] != '{' || s[len(s)-1] != '}' {
		return out
	}
	s = s[1 : len(s)-1]
	for i := 0; i < len(s); {
		key, next, ok := quotedAt(s, i)
		if !ok || next >= len(s) || s[next] != '=' {
			return out // the `…+N` marker, or junk
		}
		raw, next, ok := quotedAt(s, next+1)
		if !ok {
			return out
		}
		var str string
		if json.Unmarshal([]byte(raw), &str) == nil {
			out[key] = str
		} else {
			out[key] = raw
		}
		i = next
		if i < len(s) {
			if s[i] != ',' {
				return out
			}
			i++
		}
	}
	return out
}

// quotedAt decodes the JSON string at s[i] and returns it with the index just
// past it.
func quotedAt(s string, i int) (string, int, bool) {
	if i >= len(s) || s[i] != '"' {
		return "", i, false
	}
	end := scanQuoted(s, i)
	if end < 0 {
		return "", i, false
	}
	var v string
	if json.Unmarshal([]byte(s[i:end]), &v) != nil {
		return "", i, false
	}
	return v, end, true
}
