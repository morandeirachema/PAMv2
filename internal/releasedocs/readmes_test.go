package releasedocs

import (
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// What every README in this repository gives its reader, whatever it is about.
// Each is a floor, read off the text; none can say a page is good, only that it
// has stopped being a note to oneself.
var readmeFloor = []struct {
	what string
	has  *regexp.Regexp
}{
	// What this is, before any detail: a named block, in either language.
	{"an at-a-glance block (## At a glance, ## TL;DR, ## En pocas palabras, or a table in its first screen)",
		regexp.MustCompile(`(?im)^## (at a glance|tl;dr|en pocas palabras)\b`)},
	// A picture of the thing.
	{"a diagram (a mermaid block)", regexp.MustCompile("(?m)^```mermaid$")},
	// How far to trust it: the maturity word, in either language.
	{"its status said plainly (alpha, or experimental for the detection rules)",
		regexp.MustCompile(`(?i)\b(alpha|alfa|experimental)\b`)},
	// A way to know it worked, or what to settle before relying on it.
	{"a way to check it worked, or a checklist before relying on it",
		regexp.MustCompile(`(?i)healthz|\bverify|\bverif|- \[ \]|before you rely|before agents use it|try it in your own|send a\s+test event|comprob`)},
}

// tableInFirstScreen reports whether a page opens with a table: four table
// lines in its first sixty, which is what an index page has instead of a
// block named "At a glance".
func tableInFirstScreen(doc string) bool {
	lines := strings.Split(doc, "\n")
	if len(lines) > 60 {
		lines = lines[:60]
	}
	n := 0
	for _, l := range lines {
		if strings.HasPrefix(l, "|") {
			n++
		}
	}
	return n >= 4
}

// TestEveryREADMEIsAProductPage holds every README to the same four things.
// The 2026-12 review found the READMEs at three levels: some rewritten as
// product pages, some left as thirty lines of notes, and four directories a
// newcomer lands in (the server's deploy/, its Helm chart, its Terraform
// modules, the agent broker's deploy/) with none at all. They were brought to
// one standard by hand; this keeps a new one, or an edit to an old one, from
// leaving it.
func TestEveryREADMEIsAProductPage(t *testing.T) {
	root := filepath.Join("..", "..")
	out, err := exec.Command("git", "-C", root, "ls-files", "-z", "--", "*.md").Output()
	if err != nil {
		t.Skipf("needs a git checkout to list tracked files: %v", err)
	}
	seen := map[string]bool{}
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if base := path.Base(name); base != "README.md" && base != "README.es.md" {
			continue
		}
		seen[name] = true
		doc := read(t, name)
		for i, f := range readmeFloor {
			if f.has.MatchString(doc) || (i == 0 && tableInFirstScreen(doc)) {
				continue
			}
			t.Errorf("%s lacks %s", name, f.what)
		}
	}
	// The directories a newcomer lands in each have one.
	for _, want := range []string{
		"README.md", "README.es.md", "docs/README.md", "extension/README.md",
		"deploy/README.md", "deploy/docker/README.md", "deploy/k8s/README.md", "deploy/helm/pamv1/README.md",
		"deploy/terraform/README.md", "deploy/ova/README.md",
		"agentbroker/README.md", "agentbroker/docs/README.md", "agentbroker/deploy/README.md",
		"agentbroker/deploy/docker/README.md", "agentbroker/deploy/k8s/README.md", "agentbroker/deploy/detections/README.md",
	} {
		if !seen[want] {
			t.Errorf("%s is missing: a directory people start from needs a README", want)
		}
	}
}
