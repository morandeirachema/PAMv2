package releasedocs

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// layers are the package names both trees may share (PAMv2's Phase 8): the
// agent broker's half of one program, its HTTP surface, its schema, its own
// settings and its console screens, each a layer over the server's package
// of the same name and not a copy of it. Every other pair was merged.
var layers = []string{"api", "config", "store", "web"}

// TestOnlyTheLayersShareAName holds the merge's end to the tree: the package
// names under internal/ and under internal/agents/ that are the same are
// exactly the four layers, so a fifth shared name, a copy coming back, fails
// here; and docs/ARCHITECTURE.md says why each layer stays.
func TestOnlyTheLayersShareAName(t *testing.T) {
	root := filepath.Join("..", "..")
	dirs := func(rel string) map[string]bool {
		entries, err := os.ReadDir(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, e := range entries {
			if e.IsDir() {
				out[e.Name()] = true
			}
		}
		return out
	}
	server, agents := dirs("internal"), dirs(filepath.Join("internal", "agents"))
	var shared []string
	for name := range agents {
		if server[name] {
			shared = append(shared, name)
		}
	}
	slices.Sort(shared)
	if !slices.Equal(shared, layers) {
		t.Fatalf("internal/ and internal/agents/ share %v; only the layers %v may: merge the new pair (the stronger wins, the weaker is deleted) or name it a layer here and in docs/ARCHITECTURE.md", shared, layers)
	}
	doc, err := os.ReadFile(filepath.Join(root, "docs", "ARCHITECTURE.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range layers {
		if !strings.Contains(string(doc), "`internal/agents/"+name+"`") {
			t.Errorf("docs/ARCHITECTURE.md does not say why `internal/agents/%s` stays", name)
		}
	}
}
