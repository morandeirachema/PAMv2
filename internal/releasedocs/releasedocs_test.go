package releasedocs

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// lastBrokerImage is the last release that published the agent broker's own
// image, ghcr.io/morandeirachema/pamv2-broker: PAMv2's Phase 7 retired it.
const lastBrokerImage = "0.1.0"

var (
	digestRe       = regexp.MustCompile(`sha256:[0-9a-f]{64}`)
	changelogSecRe = regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\]`)
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestReleaseDigestsAgree holds the image digests the documents give to the
// one place each is recorded: the release's section of CHANGELOG.md. A digest
// reaches the documents by hand, after the release publishes, and nothing else
// would notice a mistyped copy or one left over from an older release. PAMv1
// learned that across several releases (its Phases 262 and 267). The rules:
//
//   - the newest release section names the image, with its digest, and for
//     v0.1.0, the last release that published one, the agent broker's own
//     too (PAMv2's Phase 7 made the agent broker part of the one image);
//   - every full digest in a living document (anything tracked outside
//     docs/history/) is one CHANGELOG.md records.
func TestReleaseDigestsAgree(t *testing.T) {
	changelog := read(t, "CHANGELOG.md")
	idx := changelogSecRe.FindAllStringSubmatchIndex(changelog, -1)
	if len(idx) == 0 {
		t.Fatal("CHANGELOG.md: no `## [X.Y.Z]` release section")
	}
	end := len(changelog)
	if len(idx) > 1 {
		end = idx[1][0]
	}
	newest := changelog[idx[0][0]:end]
	version := changelog[idx[0][2]:idx[0][3]]
	images := []string{"ghcr.io/morandeirachema/pamv2:" + version}
	if version == lastBrokerImage {
		images = append(images, "ghcr.io/morandeirachema/pamv2-broker:"+version)
	}
	for _, image := range images {
		at := strings.Index(newest, image)
		if at < 0 {
			t.Errorf("CHANGELOG.md [%s]: does not name the image %s", version, image)
			continue
		}
		line := newest[at:]
		if nl := strings.Index(line, "\n"); nl >= 0 {
			line = line[:nl]
		}
		if !digestRe.MatchString(line) {
			t.Errorf("CHANGELOG.md [%s]: %s is named without its digest on the same line", version, image)
		}
	}

	root := filepath.Join("..", "..")
	out, err := exec.Command("git", "-C", root, "ls-files", "-z", "--", "*.md").Output()
	if err != nil {
		t.Skipf("needs a git checkout to list tracked files: %v", err)
	}
	for _, name := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if name == "CHANGELOG.md" || strings.HasPrefix(name, "docs/history/") {
			continue
		}
		for _, d := range digestRe.FindAllString(read(t, name), -1) {
			if !strings.Contains(changelog, d) {
				t.Errorf("%s gives the digest %s, which no release in CHANGELOG.md records", name, d)
			}
		}
	}
}
