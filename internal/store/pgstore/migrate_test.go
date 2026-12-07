package pgstore

import (
	"io/fs"
	"sort"
	"strings"
	"testing"
)

// TestLoadMigrations checks the server's track: its files are embedded, start
// at 0001_init, and are uniquely versioned and name-ordered.
func TestLoadMigrations(t *testing.T) {
	tr := ServerTrack()
	entries, err := fs.ReadDir(tr.FS, tr.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		t.Fatal("no migrations embedded")
	}

	// Baseline is 0001_init and creates the core tables.
	if !sort.StringsAreSorted(names) {
		t.Fatal("migrations are not ordered by name")
	}
	if names[0] != "0001_init.sql" || tr.Version(names[0]) != "0001" {
		t.Fatalf("first migration = %q (version %q), want 0001_init", names[0], tr.Version(names[0]))
	}
	b, err := fs.ReadFile(tr.FS, tr.Dir+"/"+names[0])
	if err != nil || !strings.Contains(string(b), "CREATE TABLE") {
		t.Fatalf("0001 should contain DDL: %v", err)
	}

	// Versions are unique.
	seen := map[string]bool{}
	for _, n := range names {
		v := tr.Version(n)
		if seen[v] {
			t.Fatalf("duplicate migration version %q", v)
		}
		seen[v] = true
	}
}
