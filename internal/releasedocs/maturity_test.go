package releasedocs

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// maturityBannerRe is the banner house style §4 puts on any document a
// newcomer might land on first: "> ⚠️ **Alpha · for learning purposes.** …".
// The word before the separator is the project's maturity.
var maturityBannerRe = regexp.MustCompile(`⚠️ \*\*(\p{L}+) · `)

// maturityRecords are documents kept as they were written: they say what the
// two predecessor projects called themselves at the time.
var maturityRecords = []string{
	"docs/history/",
	"agentbroker/ROADMAP.md",
	"agentbroker/CHANGELOG.md",
}

// TestMaturityIsAlpha holds every maturity banner to one word. PAMv2 is alpha
// until its roadmap has merged its two programs; PAMv1 called itself beta, and
// its documents came into this repository saying so. The same drift has
// happened before in the other direction: on 2026-07-28 PAMv1's documentation
// hub still said Alpha while its README said Beta, "the entry point
// contradicting the doc that links to it". A banner in Spanish says Alfa.
func TestMaturityIsAlpha(t *testing.T) {
	root := filepath.Join("..", "..")
	out, err := exec.Command("git", "-C", root, "ls-files", "-z", "--", "*.md").Output()
	if err != nil {
		t.Skipf("needs a git checkout to list tracked files: %v", err)
	}
	banners := 0
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		record := false
		for _, r := range maturityRecords {
			record = record || name == r || (strings.HasSuffix(r, "/") && strings.HasPrefix(name, r))
		}
		if record {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name))) // #nosec G304 -- tracked repository files, listed by git
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			m := maturityBannerRe.FindStringSubmatch(codeSpanRe.ReplaceAllString(line, "``"))
			if m == nil {
				continue
			}
			banners++
			if m[1] != "Alpha" && m[1] != "Alfa" {
				t.Errorf("%s:%d: the maturity banner says %q; PAMv2 is alpha", name, i+1, m[1])
			}
		}
	}
	if banners < 10 {
		t.Fatalf("only %d maturity banners found; the pattern this test looks for has drifted", banners)
	}
	for _, f := range []string{"README.md", "README.es.md", "wiki/Home.md"} {
		if !maturityBannerRe.MatchString(read(t, f)) {
			t.Errorf("%s: no maturity banner; it is where a newcomer lands first", f)
		}
	}
}
