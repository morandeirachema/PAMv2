package broker

import (
	"encoding/json"
	"strings"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
)

// ParseFields reads a `key:value key:"quoted" …` audit detail back into a map
// (Phase 20). It is the inverse of what chainEvent writes with Field: a quoted
// value is a JSON string and is unquoted exactly as Field quoted it; a bare
// value (a call id, a digest, a number) runs to the next space; the `args:{…}`
// summary is kept raw with its braces balanced across the quoted strings
// inside it. Keys are `[A-Za-z0-9_]+`; a malformed tail ends the parse and
// what was read so far is returned, so a reviewer tool never panics on an
// edited row. The parser lives beside Field so there is one quoting and one
// unquoting of the record.
func ParseFields(detail string) map[string]string {
	out := map[string]string{}
	i, n := 0, len(detail)
	for i < n {
		// Skip separators.
		for i < n && detail[i] == ' ' {
			i++
		}
		// Key.
		start := i
		for i < n && isKeyByte(detail[i]) {
			i++
		}
		if start == i || i >= n || detail[i] != ':' {
			return out
		}
		key := detail[start:i]
		i++ // ':'
		if i >= n {
			out[key] = ""
			return out
		}
		switch detail[i] {
		case '"':
			end := scanQuoted(detail, i)
			if end < 0 {
				return out
			}
			var s string
			if err := json.Unmarshal([]byte(detail[i:end]), &s); err != nil {
				return out
			}
			out[key] = s
			i = end
		case '{':
			end := scanBraced(detail, i)
			if end < 0 {
				return out
			}
			out[key] = detail[i:end]
			i = end
		default:
			end := strings.IndexByte(detail[i:], ' ')
			if end < 0 {
				out[key] = detail[i:]
				return out
			}
			out[key] = detail[i : i+end]
			i += end
		}
	}
	return out
}

func isKeyByte(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// scanQuoted returns the index just past the JSON string starting at s[i]
// (which must be '"'), honouring backslash escapes, or -1 when unterminated.
func scanQuoted(s string, i int) int {
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return -1
}

// scanBraced returns the index just past the balanced `{…}` starting at s[i],
// skipping over quoted strings (which may contain braces), or -1.
func scanBraced(s string, i int) int {
	depth := 0
	for j := i; j < len(s); j++ {
		switch s[j] {
		case '"':
			end := scanQuoted(s, j)
			if end < 0 {
				return -1
			}
			j = end - 1
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return j + 1
			}
		}
	}
	return -1
}

// CallerOf is the policy engine's view of a verified identity, exported so a
// what-if evaluation (Phase 20) judges a would-be call exactly as ProcessCall
// would: same projection, nothing taken from the arguments.
func CallerOf(id *agentid.Identity) policy.Caller { return callerOf(id) }

// ArgCap is the argument-size limit ProcessCall refuses above (0 = none).
func (b *Broker) ArgCap() int { return b.maxArgBytes }

// ValidToolName reports whether a tool name has the shape ProcessCall accepts
// before any work (gap G32).
func ValidToolName(name string) bool { return toolNameRE.MatchString(name) }
