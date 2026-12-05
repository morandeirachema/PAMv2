package releasedocs

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A Mermaid entity such as #59; is how a diagram writes a character that
// would otherwise mean something to the parser.
var mermaidEntityRe = regexp.MustCompile(`#\d+;`)

// TestSequenceDiagramsHaveNoBareSemicolon holds every sequence diagram to the
// one rule that broke six of the repository's eighty-four diagrams. In a
// Mermaid sequence diagram a semicolon ends the statement, so a message or a
// note that says "recorded; the secret never crosses this line" is parsed as
// two statements, the second of which is not one, and GitHub shows "Unable to
// render rich display" in place of the diagram.
//
// Nothing that reads the text can see it: the Markdown is well formed and the
// links resolve. It was found on 2026-12-05 by loading every page with a
// diagram in a browser and asking the page which diagrams it had rendered;
// four of the six had been broken since they were written. Write a comma, or
// the entity #59; where a semicolon is really meant.
func TestSequenceDiagramsHaveNoBareSemicolon(t *testing.T) {
	root := filepath.Join("..", "..")
	out, err := exec.Command("git", "-C", root, "ls-files", "-z", "--", "*.md").Output()
	if err != nil {
		t.Skipf("needs a git checkout to list tracked files: %v", err)
	}
	diagrams := 0
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		lines := strings.Split(read(t, name), "\n")
		for i := 0; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) != "```mermaid" {
				continue
			}
			start := i + 1
			for i++; i < len(lines) && strings.TrimSpace(lines[i]) != "```"; i++ {
			}
			body := lines[start:i]
			kind := ""
			for _, l := range body {
				if kind = strings.TrimSpace(l); kind != "" {
					break
				}
			}
			if !strings.HasPrefix(kind, "sequenceDiagram") {
				continue
			}
			diagrams++
			for k, l := range body {
				if strings.Contains(mermaidEntityRe.ReplaceAllString(l, ""), ";") {
					t.Errorf("%s:%d: a semicolon inside a sequence diagram ends the statement, and GitHub will not render the diagram: %s",
						name, start+k+1, strings.TrimSpace(l))
				}
			}
		}
	}
	if diagrams < 10 {
		t.Fatalf("only %d sequence diagrams found: the scan has stopped reading what it guards", diagrams)
	}
}
