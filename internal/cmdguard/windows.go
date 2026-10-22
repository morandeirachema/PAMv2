package cmdguard

import (
	"regexp"
	"strings"
)

// Phase 41. A deny list is matched against a command as written, and on
// Windows that is not always the command that runs: cmd.exe strips its escape
// character outside double quotes, so `sh^utdown` runs shutdown; it edits a
// variable in place, so `%COMSPEC:~-7,1%` spells a letter; `cmd /v:on` expands
// `!x!` after the line is read; PowerShell takes a whole script as base64 with
// -EncodedCommand and drops a backtick before an ordinary letter. No pattern
// matches those, and no human reading a parked call can either. WindowsEvasion
// names the first such construct so winrm_exec refuses the command before the
// deny list runs; BlockedFold matches the list against the command lower-cased
// as well, because Windows commands are case-insensitive. This is still a
// tripwire: PowerShell is a language, and the boundary is policy (which
// commands an agent may send) and the account's rights.

var windowsEvasions = []struct {
	name string
	re   *regexp.Regexp
}{
	{"control character", regexp.MustCompile(`[\x00-\x08\x0a-\x1f\x7f]`)},
	{"variable substring or substitution (%VAR:...%)", regexp.MustCompile(`%[^%\s]*:[^%]*%`)},
	{"delayed expansion (cmd /v)", regexp.MustCompile(`(?i)\bcmd(\.exe)?((\s+/[a-z](:\w+)?)*?)\s+/v(:on)?(\s|$)`)},
	{"PowerShell encoded command", regexp.MustCompile(`(?i)\b(powershell|pwsh)(\.exe)?\b.*\s[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)(\s|:|$)`)},
	{"PowerShell escape (`)", regexp.MustCompile("(?i)\\b(powershell|pwsh)(\\.exe)?\\b.*`")},
}

// WindowsEvasion reports the first construct in cmd that makes what runs on a
// Windows host differ from what a pattern or a reader sees, and whether there
// is one.
func WindowsEvasion(cmd string) (construct string, found bool) {
	if caretOutsideQuotes(cmd) {
		return "cmd escape (^)", true
	}
	for _, e := range windowsEvasions {
		if e.re.MatchString(cmd) {
			return e.name, true
		}
	}
	return "", false
}

// caretOutsideQuotes is cmd.exe's own rule: `^` escapes the next character
// except between double quotes, where it is an ordinary character.
func caretOutsideQuotes(s string) bool {
	quoted := false
	for _, r := range s {
		switch r {
		case '"':
			quoted = !quoted
		case '^':
			if !quoted {
				return true
			}
		}
	}
	return false
}

// BlockedFold is Blocked for a case-insensitive shell: cmd matches when it, or
// its lower-cased form, matches a pattern. It can only block more than Blocked.
func (g *Guard) BlockedFold(cmd string) (pattern string, blocked bool) {
	if p, ok := g.Blocked(cmd); ok {
		return p, true
	}
	return g.Blocked(strings.ToLower(cmd))
}
