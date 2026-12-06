package releasedocs

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	productPhaseRe  = regexp.MustCompile(`(?m)^## Phase (\d+) — .+ (✅|⬜)$`)
	productStatusEn = regexp.MustCompile(`\*\*Status\.\*\* Phase (\d+) of (\d+) has shipped`)
	productStatusEs = regexp.MustCompile(`\*\*Estado\.\*\* La fase (\d+) de (\d+) está publicada`)
	versionsEn      = regexp.MustCompile(`the server at v(\d+\.\d+\.\d+) and the agent broker at v(\d+\.\d+\.\d+)`)
	versionsEs      = regexp.MustCompile(`el servidor en la v(\d+\.\d+\.\d+) y el bróker de agentes en la v(\d+\.\d+\.\d+)`)
	tableRowEn      = regexp.MustCompile(`(?m)^\| (\d+) \| \*\*.+\| (✅|Planned) \|$`)
	tableRowEs      = regexp.MustCompile(`(?m)^\| (\d+) \| \*\*.+\| (✅|Planificada) \|$`)
	brokerReleaseRe = regexp.MustCompile(`(?m)^## v(\d+\.\d+\.\d+)\b`)
)

// brokerChangelog is the agent broker's own changelog, which names the
// version its code is at until PAMv2 releases both programs as one.
const brokerChangelog = "docs/history/PAMvMCP-CHANGELOG.md"

// oneLine folds a document's whitespace, so a sentence that wraps in the
// source still matches as a sentence.
func oneLine(doc string) string { return strings.Join(strings.Fields(doc), " ") }

// productPhases reads PAMv2's roadmap: the newest shipped phase and the last
// planned one. Shipped phases must be the first ones, with no gap: a phase
// cannot ship before the one it builds on.
func productPhases(t *testing.T) (shipped, last int) {
	t.Helper()
	heads := productPhaseRe.FindAllStringSubmatch(read(t, "ROADMAP.md"), -1)
	if len(heads) == 0 {
		t.Fatal("ROADMAP.md: no '## Phase N — title ✅' or '⬜' heading; has the format changed?")
	}
	shipped = -1
	for i, h := range heads {
		n, _ := strconv.Atoi(h[1])
		if n != i {
			t.Fatalf("ROADMAP.md: heading %d is Phase %d; phases are numbered from 0 with no gap", i, n)
		}
		if h[2] == "✅" {
			if shipped != n-1 {
				t.Fatalf("ROADMAP.md: Phase %d is marked shipped, but Phase %d before it is not", n, n-1)
			}
			shipped = n
		}
		last = n
	}
	if shipped < 0 {
		t.Fatal("ROADMAP.md: no phase is marked shipped")
	}
	return shipped, last
}

// TestProductStatusLine holds PAMv2's own top-level documents to each other.
// The README is where a reader learns what exists, and a status line is the
// first thing to go stale: PAMv1 found thirteen of its documents disagreeing
// about which phases had shipped (its Phase 267), and the agent broker's
// README once named a release five phases old. Here:
//
//   - the roadmap's banner says what its own phase headings say;
//   - each README's status line names the newest shipped phase and the last
//     planned one, and its roadmap table marks the same phases shipped;
//   - each README names the version each program is at, which is the newest
//     entry of that program's changelog;
//   - the changelog has an entry for every shipped phase.
func TestProductStatusLine(t *testing.T) {
	shipped, last := productPhases(t)

	banner := "Phase 0 is shipped."
	if shipped > 0 {
		banner = fmt.Sprintf("Phases 0–%d are shipped.", shipped)
	}
	switch {
	case shipped+1 == last:
		banner += fmt.Sprintf(" Phase %d is planned.", last)
	case shipped < last:
		banner += fmt.Sprintf(" Phases %d–%d are planned.", shipped+1, last)
	}
	if !strings.Contains(read(t, "ROADMAP.md"), "**"+banner+"**") {
		t.Errorf("ROADMAP.md: its headings say %q, and its banner does not", banner)
	}

	server := changelogSecRe.FindStringSubmatch(read(t, serverChangelog))
	broker := brokerReleaseRe.FindStringSubmatch(read(t, brokerChangelog))
	if server == nil || broker == nil {
		t.Fatalf("no newest release found in %s or %s", serverChangelog, brokerChangelog)
	}

	for _, d := range []struct {
		file             string
		status, versions *regexp.Regexp
		row              *regexp.Regexp
	}{
		{"README.md", productStatusEn, versionsEn, tableRowEn},
		{"README.es.md", productStatusEs, versionsEs, tableRowEs},
	} {
		doc := read(t, d.file)
		flat := oneLine(doc)
		if m := d.status.FindStringSubmatch(flat); m == nil {
			t.Errorf("%s: the status line is missing or reworded", d.file)
		} else if m[1] != strconv.Itoa(shipped) || m[2] != strconv.Itoa(last) {
			t.Errorf("%s: says phase %s of %s has shipped; ROADMAP.md says %d of %d", d.file, m[1], m[2], shipped, last)
		}
		if m := d.versions.FindStringSubmatch(flat); m == nil {
			t.Errorf("%s: the sentence naming each program's version is missing or reworded", d.file)
		} else {
			if m[1] != server[1] {
				t.Errorf("%s: says the server is at v%s; %s's newest entry is %s", d.file, m[1], serverChangelog, server[1])
			}
			if m[2] != broker[1] {
				t.Errorf("%s: says the agent broker is at v%s; %s's newest entry is %s", d.file, m[2], brokerChangelog, broker[1])
			}
		}
		rows := d.row.FindAllStringSubmatch(doc, -1)
		if len(rows) != last+1 {
			t.Errorf("%s: the roadmap table has %d phase rows; ROADMAP.md has %d phases", d.file, len(rows), last+1)
		}
		for _, r := range rows {
			n, _ := strconv.Atoi(r[1])
			if (r[2] == "✅") != (n <= shipped) {
				t.Errorf("%s: the roadmap table marks Phase %d %q; ROADMAP.md says shipped through %d", d.file, n, r[2], shipped)
			}
		}
	}

	changelog := read(t, "CHANGELOG.md")
	for n := 0; n <= shipped; n++ {
		if !regexp.MustCompile(fmt.Sprintf(`(?m)^### Phase %d: `, n)).MatchString(changelog) {
			t.Errorf("CHANGELOG.md: no '### Phase %d: …' entry, and ROADMAP.md marks that phase shipped", n)
		}
	}
}
