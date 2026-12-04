package releasedocs

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	inlineLinkRe = regexp.MustCompile(`\]\(<?([^)\s<>]+)>?(?:\s+"[^"]*")?\)`)
	refLinkRe    = regexp.MustCompile(`^\s{0,3}\[[^\]]+\]:\s+<?(\S+?)>?(?:\s.*)?$`)
	htmlLinkRe   = regexp.MustCompile(`(?:href|src)="([^"]+)"`)
	schemeRe     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:`)
	// A link into this repository by its full address: a file or directory on
	// main, or a wiki page.
	ownTreeRe = regexp.MustCompile(`^https://github\.com/morandeirachema/PAMv2/(?:blob|tree)/main/([^#?]+)`)
	ownWikiRe = regexp.MustCompile(`^https://github\.com/morandeirachema/PAMv2/wiki(?:/([^#?/]+))?(?:[#?].*)?$`)
	// The two repositories PAMv2 replaces. They are archived and private, so a
	// link to either is a dead link for every reader but the maintainer.
	predecessorRe = regexp.MustCompile(`(?i)^https?://github\.com/morandeirachema/(?:pamv1|pamvmcp)(?:[/#?.]|$)`)
)

// wikiDir holds the wiki's pages. GitHub serves each as /wiki/<file name
// without .md>, and a link between pages is that bare name.
const wikiDir = "wiki"

// linkTargets returns every link target in one Markdown document with its
// line number: inline links, reference definitions, and href/src attributes
// of inline HTML. Fenced blocks and code spans are skipped, since a link
// written there is an example, not a link.
func linkTargets(doc string) (targets []string, lines []int) {
	fenced := false
	for i, line := range strings.Split(doc, "\n") {
		if s := strings.TrimSpace(line); strings.HasPrefix(s, "```") || strings.HasPrefix(s, "~~~") {
			fenced = !fenced
			continue
		}
		if fenced {
			continue
		}
		text := codeSpanRe.ReplaceAllString(line, "``")
		for _, re := range []*regexp.Regexp{inlineLinkRe, refLinkRe, htmlLinkRe} {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				targets = append(targets, m[1])
				lines = append(lines, i+1)
			}
		}
	}
	return targets, lines
}

// TestMarkdownLinksResolve follows every link in every tracked Markdown file
// that points somewhere inside this repository, and fails on one that leads
// nowhere. PAMv2's Phase 0 moved four top-level documents and put a second
// project's tree under agentbroker/: 617 relative links had to keep working,
// and nothing checked them. The rules:
//
//   - a relative link resolves to a tracked file or directory, from the
//     directory of the file that holds it;
//   - a link between wiki pages is the page's name, and that page exists;
//   - a full address into this repository (…/blob/main/…, …/tree/main/…,
//     …/wiki/…) names something that exists;
//   - nothing links to the PAMv1 or PAMvMCP repository. Both are archived and
//     private; their history, tags and documents are here.
//
// Anchors are not checked: only the file part of a link is.
func TestMarkdownLinksResolve(t *testing.T) {
	root := filepath.Join("..", "..")
	out, err := exec.Command("git", "-C", root, "ls-files", "-z", "--", "*.md").Output()
	if err != nil {
		t.Skipf("needs a git checkout to list tracked files: %v", err)
	}
	exists := func(rel string) bool {
		_, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
		return err == nil
	}
	var bad []string
	checked := 0
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name))) // #nosec G304 -- tracked repository files, listed by git
		if err != nil {
			t.Fatal(err)
		}
		inWiki := path.Dir(name) == wikiDir
		targets, lines := linkTargets(string(b))
		for i, target := range targets {
			fail := func(why string) {
				bad = append(bad, name+":"+strconv.Itoa(lines[i])+": "+target+"  ("+why+")")
			}
			switch {
			case predecessorRe.MatchString(target):
				fail("links to a predecessor repository, which is archived and private")
			case ownTreeRe.MatchString(target):
				checked++
				if p := ownTreeRe.FindStringSubmatch(target)[1]; !exists(strings.TrimSuffix(p, "/")) {
					fail("no such path on main")
				}
			case ownWikiRe.MatchString(target):
				checked++
				if page := ownWikiRe.FindStringSubmatch(target)[1]; page != "" && !exists(path.Join(wikiDir, page+".md")) {
					fail("no such wiki page")
				}
			case schemeRe.MatchString(target), strings.HasPrefix(target, "#"), strings.HasPrefix(target, "/"):
				// Another site, an anchor in the same page, or a site-absolute path.
			default:
				file, _, _ := strings.Cut(target, "#")
				if file == "" {
					continue
				}
				checked++
				if inWiki && !strings.Contains(file, "/") && path.Ext(file) == "" {
					if !exists(path.Join(wikiDir, file+".md")) {
						fail("no such wiki page")
					}
					continue
				}
				if !exists(path.Join(path.Dir(name), file)) {
					fail("no such file")
				}
			}
		}
	}
	if len(bad) > 0 {
		t.Errorf("%d links lead nowhere:\n%s", len(bad), strings.Join(bad, "\n"))
	}
	if checked < 500 {
		t.Fatalf("only %d links were checked; the patterns this test looks for have drifted", checked)
	}
}

// TestLinkTargets pins what the gate reads as a link and what it leaves alone.
func TestLinkTargets(t *testing.T) {
	doc := strings.Join([]string{
		"See [the guide](docs/GUIDE.md#setup) and [another](<docs/A.md> \"title\").",
		"[ref]: ../ROADMAP.md",
		`<img src="img/menu.svg" alt="menu"> <a href="LICENSE">licence</a>`,
		"A span is not a link: `[x](nope.md)`.",
		"```",
		"[y](also-nope.md)",
		"```",
		"[z](https://example.com/page)",
	}, "\n")
	got, _ := linkTargets(doc)
	want := []string{"docs/GUIDE.md#setup", "docs/A.md", "../ROADMAP.md", "img/menu.svg", "LICENSE", "https://example.com/page"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("link targets:\n got %q\nwant %q", got, want)
	}
}
