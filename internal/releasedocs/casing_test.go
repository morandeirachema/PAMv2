package releasedocs

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// projectNames maps each lowercase spelling the test hunts for to the way the
// name is written in prose: the product, and PAMv1, the project its server
// continues. They are kept in one place so this file's own prose can follow
// the rule it enforces.
//
// The agent broker's name, PAMvMCP, follows the same rule and is not gated
// here. Its lowercase form is also the name of its binary and the token it
// puts on the wire (a database application_name, a JWT audience, a syslog
// app-name), so "run it with -genkey" and a string literal that starts with it
// read exactly like prose to a pattern. It is held by review, as it was in
// PAMvMCP.
var projectNames = map[string]string{
	"pamv" + "1": "PAMv1",
	"pamv" + "2": "PAMv2",
}

var (
	// The match is an argument to a command-line flag or to a Helm, systemd or
	// account command: "-n pamv1", "helm install pamv1", "systemctl status
	// pamv1", "id pamv1".
	argumentOfRe = regexp.MustCompile(`(?:^|[\s(])(?:-{1,2}[A-Za-z][\w-]*|helm(?: secrets)? (?:install|upgrade|template|uninstall)|systemctl [a-z-]+|id|/usr/sbin/nologin)\s+$`)
	// The whole line is a Debian preseed answer whose value is the name (the
	// appliance's hostname): "d-i netcfg/hostname string pamv1".
	preseedValueRe = perName(func(name string) string {
		return `^d-i\s+\S+\s+(?:string|password)\s+` + name + `\s*$`
	})
	// The whole line is a YAML scalar: "namespace: pamv1", with an optional
	// trailing comment.
	yamlValueRe = perName(func(name string) string {
		return `^\s*(?:-\s+)?[\w./-]+:\s+` + name + `\s*(?:#.*)?$`
	})
	// A Markdown code span.
	codeSpanRe = regexp.MustCompile("`[^`]*`")
)

// perName compiles one pattern for each project name.
func perName(pattern func(name string) string) map[string]*regexp.Regexp {
	m := make(map[string]*regexp.Regexp, len(projectNames))
	for name := range projectNames {
		m[name] = regexp.MustCompile(pattern(name))
	}
	return m
}

// skipCasing are the paths the test does not read. Applied migrations are
// never edited, so their comments keep the spelling they shipped with.
var skipCasing = []string{
	"go.mod",
	"go.sum",
	"internal/store/pgstore/migrations/",
	"agentbroker/internal/store/pgstore/migrations/",
}

// TestProjectNameCasing is the gate for house style §8 (docs/README.md): the
// project is PAMv2 in prose, the project its server continues is PAMv1, and
// each is lowercase only where it is an identifier — the module path, an
// image, Kubernetes and Helm names, file paths. PAMv1's #463 and #464 fixed
// the casing by hand, one sweep at a time, and each sweep missed files the
// next one found.
//
// A lowercase match is an identifier, and allowed, when any of these hold:
//
//   - it is glued to a path, URL, flag, key or quote on either side
//     (`/`, `.`, `-`, `_`, `@`, `:`, `=`, `$`, `{`, `<`, `#`, a backtick, or a
//     closing quote), so "ghcr.io/…/pamv1:0.0.79" and a string literal
//     holding exactly the name both pass;
//   - it is the argument of a flag or of a Helm or systemd command;
//   - its line is a YAML `key: value`, or a preseed answer, with it as the
//     whole value;
//   - it is inside a Markdown code span or fenced block.
//
// Everything else is prose and fails, with a pointer to the line. The fix is
// the name as prose writes it, or backticks when the lowercase identifier is
// what is meant.
func TestProjectNameCasing(t *testing.T) {
	root := filepath.Join("..", "..")
	out, err := exec.Command("git", "-C", root, "ls-files", "-z").Output()
	if err != nil {
		t.Skipf("needs a git checkout to list tracked files: %v", err)
	}
	files := strings.Split(strings.TrimRight(string(out), "\x00"), "\x00")
	for _, project := range sortedNames() {
		var bad []string
		for _, name := range files {
			if skippedForCasing(name) {
				continue
			}
			b, err := os.ReadFile(filepath.Join(root, name)) // #nosec G304 -- tracked repository files, listed by git
			if err != nil {
				t.Fatal(err)
			}
			if bytes.IndexByte(b, 0) >= 0 || !bytes.Contains(b, []byte(project)) {
				continue // binary, or nothing to check
			}
			bad = append(bad, proseUses(name, string(b), project)...)
		}
		if len(bad) > 0 {
			t.Errorf("%d prose uses of lowercase %s; write %s, or put an identifier in backticks (house style §8, docs/README.md):\n%s",
				len(bad), project, projectNames[project], strings.Join(bad, "\n"))
		}
	}
}

// sortedNames returns the project names in a fixed order, so a failure reads
// the same on every run.
func sortedNames() []string {
	names := make([]string, 0, len(projectNames))
	for name := range projectNames {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func skippedForCasing(name string) bool {
	for _, s := range skipCasing {
		if name == s || (strings.HasSuffix(s, "/") && strings.HasPrefix(name, s)) {
			return true
		}
	}
	return false
}

// proseUses returns "file:line: text" for every prose use of one project name
// in one file.
func proseUses(name, doc, project string) []string {
	markdown := strings.HasSuffix(name, ".md")
	fenced := false
	var bad []string
	for i, line := range strings.Split(doc, "\n") {
		text := line
		if markdown {
			if t := strings.TrimSpace(line); strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
				fenced = !fenced
				continue
			}
			if fenced {
				continue
			}
			text = codeSpanRe.ReplaceAllString(line, "``")
		}
		if hasProseUse(text, project) {
			bad = append(bad, name+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
		}
	}
	return bad
}

// hasProseUse reports whether any match of the project name on the line is
// prose.
func hasProseUse(line, project string) bool {
	if yamlValueRe[project].MatchString(line) || preseedValueRe[project].MatchString(line) {
		return false
	}
	for from := 0; ; {
		j := strings.Index(line[from:], project)
		if j < 0 {
			return false
		}
		start := from + j
		end := start + len(project)
		from = end
		if gluedBefore(line, start) || gluedAfter(line, end) {
			continue
		}
		if argumentOfRe.MatchString(line[:start]) {
			continue
		}
		return true
	}
}

func isWord(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

func gluedBefore(line string, start int) bool {
	if start == 0 {
		return false
	}
	c := line[start-1]
	return isWord(c) || strings.IndexByte("/.-@:=${<#\\`", c) >= 0
}

func gluedAfter(line string, end int) bool {
	if end == len(line) {
		return false
	}
	c := line[end]
	switch {
	case c == '\'':
		// A closing quote is glue; a possessive ("…'s") is prose.
		return !strings.HasPrefix(line[end:], "'s")
	case c == '.':
		// "pamv1.svc" is a host name; a full stop ends a sentence.
		return end+1 < len(line) && isWord(line[end+1])
	default:
		return isWord(c) || strings.IndexByte("/-@:=}>\"`", c) >= 0
	}
}

// TestProseUseHeuristic pins what the gate calls prose and what it calls an
// identifier, with one case for each kind of line it met in the repository.
// NAME stands for the lowercase name, so this file passes its own gate.
func TestProseUseHeuristic(t *testing.T) {
	cases := []struct {
		file, text string
		prose      bool
	}{
		{"policy.yaml", "# NAME Conjur policy (Phase 18)", true},
		{"policy.yaml", "    description: The NAME server process.", true},
		{"secret.yaml", "# One workload secret, sourced from NAME.", true},
		{".env.example", "# pair with NAME's TOTP MFA.", true},
		{"manifest.json", `  "name": "NAME Autofill",`, true},
		{"NOTICE", "NAME", true},
		{"preseed.cfg", "d-i passwd/user-fullname string NAME appliance admin", true},
		{"README.md", "Then NAME starts.", true},

		{"go.mod", "module github.com/morandeirachema/NAME", false},
		{"deployment.yaml", "image: ghcr.io/morandeirachema/NAME:0.0.79", false},
		{"README.md", "kubectl -n NAME create secret generic pam-secrets \\", false},
		{"ci.yml", "helm template NAME deploy/helm/NAME \\", false},
		{"README.md", "systemctl status NAME          # the service", false},
		{"deployment.yaml", "  namespace: NAME", false},
		{"guacd.yaml", "  app.kubernetes.io/name: NAME   # pam-server only", false},
		{"main.go", `	RPDisplayName: "NAME",`, false},
		{"preseed.cfg", "d-i netcfg/hostname string NAME", false},
		{"firstboot.sh", `chown root:NAME "$ENV_FILE"`, false},
		{"README.md", "PAM_CONJUR_URL=https://conjur.NAME.svc.cluster.local", false},
		{"firstboot.sh", "if ! id NAME >/dev/null 2>&1; then", false},
		{"10-base.sh", "install -d -o NAME -g NAME -m 0750 /var/lib/NAME", false},
		{"ADMIN-GUIDE.md", "Run `kubectl -n NAME logs` to see it.", false},
		{"README.md", "```bash\nNAME starts here\n```", false},
	}
	for _, project := range sortedNames() {
		for _, c := range cases {
			text := strings.ReplaceAll(c.text, "NAME", project)
			if got := len(proseUses(c.file, text, project)) > 0; got != c.prose {
				t.Errorf("%s %q: prose = %v, want %v", c.file, text, got, c.prose)
			}
		}
	}
}
