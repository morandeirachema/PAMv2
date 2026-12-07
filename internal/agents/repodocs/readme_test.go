package repodocs

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const tldrHeading = "## TL;DR"

// brokerDir is the agent broker's directory under the module root. Since
// PAMv2 the broker shares one module with the server, so go.mod no longer
// marks where its README, ROADMAP, CHANGELOG and deploy files live.
const brokerDir = "agentbroker"

// repoRoot walks up from the package's directory to the one holding go.mod,
// the module root, and returns the agent broker's own root beneath it.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			root := filepath.Join(dir, brokerDir)
			if _, err := os.Stat(filepath.Join(root, "README.md")); err != nil {
				t.Fatalf("the agent broker's root is not at %s: %v", root, err)
			}
			return root
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test's directory")
		}
		dir = parent
	}
}

func mustRead(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// facts is what the repository says about itself, read from where each fact
// is decided.
type facts struct {
	version string // newest release section of PAMv2's CHANGELOG.md
	shipped int    // highest ✅ phase of PAMv2's ROADMAP.md
	planned []int  // the phases after it
	tools   int    // native tools: registered in internal/api/tools.go, or reserved in internal/policy/reserved.go
	kinds   int    // target kinds declared in internal/store/store.go
}

var (
	releaseRE = regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\]`)
	phaseRE   = regexp.MustCompile(`(?m)^## Phase (\d+) — (.*)$`)
	toolRE    = regexp.MustCompile(`(?m)^\s*reg\.Register\(&`)
	// The two tools the front door answers itself (Phase 45) are native tools an
	// agent is listed, and are declared where their names are reserved.
	reservedRE = regexp.MustCompile(`(?m)^\s*Tool[A-Z]\w*\s*=\s*"`)
	kindRE     = regexp.MustCompile(`(?m)^\s*TargetKind\w+\s*=\s*"`)
)

func readFacts(t *testing.T, root string) facts {
	t.Helper()
	var f facts

	// The agent broker ships with PAMv2 since its Phase 1: one tag releases
	// both programs, so the release and the phases are PAMv2's own.
	m := releaseRE.FindStringSubmatch(mustRead(t, root, "../CHANGELOG.md"))
	if m == nil {
		t.Fatal("CHANGELOG.md: no `## [X.Y.Z]` release section")
	}
	f.version = "v" + m[1]

	phases := phaseRE.FindAllStringSubmatch(mustRead(t, root, "../ROADMAP.md"), -1)
	if len(phases) == 0 {
		t.Fatal("ROADMAP.md: no `## Phase N — …` heading")
	}
	done := map[int]bool{}
	f.shipped = -1
	for _, p := range phases {
		n, err := strconv.Atoi(p[1])
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(p[2], "✅") {
			done[n] = true
			if n > f.shipped {
				f.shipped = n
			}
		} else {
			f.planned = append(f.planned, n)
		}
	}
	for n := 0; n <= f.shipped; n++ {
		if !done[n] {
			t.Errorf("ROADMAP.md: Phase %d is not ✅ and Phase %d is; phases ship in order", n, f.shipped)
		}
	}
	sort.Ints(f.planned)
	for i, n := range f.planned {
		if n != f.shipped+1+i {
			t.Errorf("ROADMAP.md: planned phases %v do not follow Phase %d one by one", f.planned, f.shipped)
			break
		}
	}

	registered := len(toolRE.FindAllString(mustRead(t, root, "../internal/agents/api/tools.go"), -1))
	reserved := len(reservedRE.FindAllString(mustRead(t, root, "../internal/agents/policy/reserved.go"), -1))
	f.tools = registered + reserved
	f.kinds = len(kindRE.FindAllString(mustRead(t, root, "../internal/agents/store/store.go"), -1))
	if registered == 0 || reserved == 0 || f.kinds == 0 {
		t.Fatalf("read %d registered and %d reserved native tools and %d target kinds; the patterns no longer match the source", registered, reserved, f.kinds)
	}
	return f
}

func (f facts) plannedText() string {
	switch len(f.planned) {
	case 0:
		return "no phase planned"
	case 1:
		return fmt.Sprintf("Phase %d planned", f.planned[0])
	}
	return fmt.Sprintf("Phases %d–%d planned", f.planned[0], f.planned[len(f.planned)-1])
}

// statusLine returns the `- **Status**` bullet of the README's TL;DR, its
// wrapped lines joined.
func statusLine(t *testing.T, readme string) string {
	t.Helper()
	lines := strings.Split(readme, "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == tldrHeading {
			start = i + 1
			break
		}
	}
	if start < 0 {
		t.Fatalf("README.md: no %q section", tldrHeading)
	}
	for i := start; i < len(lines); i++ {
		l := lines[i]
		if strings.HasPrefix(l, "#") {
			break
		}
		if !strings.HasPrefix(l, "- **Status**") {
			continue
		}
		status := l
		for _, next := range lines[i+1:] {
			if strings.TrimSpace(next) == "" || strings.HasPrefix(next, "- ") || strings.HasPrefix(next, "#") {
				break
			}
			status += " " + strings.TrimSpace(next)
		}
		return status
	}
	t.Fatalf("README.md: the %q section has no `- **Status**` line", tldrHeading)
	return ""
}

// The status line of this tree's README's TL;DR is where a reader gets the
// release, the phases and the size of the tool surface at a glance, so it is
// held to the files that decide each of them.
func TestRootStatusLine(t *testing.T) {
	root := repoRoot(t)
	f := readFacts(t, root)
	status := statusLine(t, mustRead(t, root, "README.md"))
	for _, want := range []string{
		f.version,
		fmt.Sprintf("Phases 0–%d shipped", f.shipped),
		f.plannedText(),
		fmt.Sprintf("%d native tools", f.tools),
		fmt.Sprintf("%d kinds of target", f.kinds),
	} {
		if !strings.Contains(status, want) {
			t.Errorf("README.md status line does not say %q:\n  %s", want, status)
		}
	}
}
