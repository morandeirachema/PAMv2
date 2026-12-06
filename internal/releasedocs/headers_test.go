package releasedocs

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	headerRe  = regexp.MustCompile(`(?m)^> Last updated: (\d{4}-\d{2}-\d{2}) · Reflects: (.*)$`)
	reflectRe = regexp.MustCompile(`^PAMv2 v(\d+\.\d+\.\d+)\.?$`)
	logRowRe  = regexp.MustCompile(`(?m)^\| (\d{4}-\d{2}-\d{2}) \|`)
)

// headerDirs are the directories whose documents describe the code and carry
// a currency stamp. Their predecessors' records live in docs/history/ and are
// not stamped.
var headerDirs = []string{"docs", "agentbroker/docs"}

// headerExempt reflect something other than a release of this repository.
var headerExempt = map[string]bool{
	"docs/RELATED-PROJECTS.md": true, // the PAM landscape, dated by its own survey
}

// TestDocHeadersAgree holds every document's currency stamp to the release it
// describes. A stamp is the first thing to go stale: PAMv1 once found thirteen
// documents whose `Reflects:` line named phases that landed two weeks after the
// date beside it. The rules:
//
//   - a document with a `> Last updated: D · Reflects: …` header reflects
//     "PAMv2 vX.Y.Z", the newest release section of CHANGELOG.md;
//   - its date D is never older than the newest row of its own change-log
//     table: the document changed, so the date must have.
func TestDocHeadersAgree(t *testing.T) {
	release := changelogSecRe.FindStringSubmatch(read(t, "CHANGELOG.md"))
	if release == nil {
		t.Fatal("CHANGELOG.md: no `## [X.Y.Z]` release section")
	}
	checked := 0
	for _, dir := range headerDirs {
		docs, err := filepath.Glob(filepath.Join("..", "..", dir, "*.md"))
		if err != nil || len(docs) == 0 {
			t.Fatalf("%s/*.md: %v", dir, err)
		}
		sort.Strings(docs)
		for _, p := range docs {
			name := dir + "/" + filepath.Base(p)
			b, err := os.ReadFile(p) // #nosec G304 -- repository documents, enumerated by glob
			if err != nil {
				t.Fatal(err)
			}
			doc := string(b)
			h := headerRe.FindStringSubmatch(doc)
			if h == nil || headerExempt[name] {
				continue
			}
			checked++
			if r := reflectRe.FindStringSubmatch(strings.TrimSpace(h[2])); r == nil {
				t.Errorf("%s: header reflects %q; it must say \"PAMv2 v%s\"", name, h[2], release[1])
			} else if r[1] != release[1] {
				t.Errorf("%s: header reflects PAMv2 v%s; CHANGELOG.md's newest release is %s", name, r[1], release[1])
			}
			newest := ""
			for _, r := range logRowRe.FindAllStringSubmatch(doc, -1) {
				if r[1] > newest {
					newest = r[1]
				}
			}
			if newest != "" && h[1] < newest {
				t.Errorf("%s: header says 'Last updated: %s' but its own change log has a row dated %s", name, h[1], newest)
			}
		}
	}
	if checked < 10 {
		t.Fatalf("only %d docs carry a Reflects header — the pattern this test looks for has drifted", checked)
	}
}
