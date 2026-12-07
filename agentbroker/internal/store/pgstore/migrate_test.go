package pgstore

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestMigrationFiles holds the embedded migrations to the rule migrate
// documents: well-formed names, numbers unique and increasing, and exactly the
// gaps that are on record (a number a phase kept and did not use). A file that
// reuses a number, or a new gap nobody explained, fails here instead of
// puzzling whoever reads schema_migrations.
func TestMigrationFiles(t *testing.T) {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	nameRE := regexp.MustCompile(`^(\d{4})_[a-z0-9_]+\.sql$`)
	var nums []int
	for _, e := range entries {
		m := nameRE.FindStringSubmatch(e.Name())
		if m == nil {
			t.Fatalf("migration %q is not NNNN_name.sql", e.Name())
		}
		n, _ := strconv.Atoi(m[1])
		if slices.Contains(nums, n) {
			t.Fatalf("migration number %04d is used twice", n)
		}
		nums = append(nums, n)
	}
	if !sort.IntsAreSorted(nums) || len(nums) == 0 || nums[0] != 1 {
		t.Fatalf("migrations must start at 0001 and sort by number: %v", nums)
	}
	// Numbers kept by a phase that changed no schema: 37, 39, 41 to 45, 49 and 54.
	unused := []int{21, 23, 25, 26, 27, 28, 29, 33, 38, 50}
	for n := 1; n <= nums[len(nums)-1]; n++ {
		has, gap := slices.Contains(nums, n), slices.Contains(unused, n)
		switch {
		case has && gap:
			t.Fatalf("%04d is recorded as unused but a file carries it", n)
		case !has && !gap:
			t.Fatalf("%04d names no file and is not recorded as unused: say why in migrate.go, or do not skip it", n)
		}
	}
}

// TestBrokerTablesAreTheMigrations: the tables leaveDefaultSchema moves are
// exactly the ones the migrations create, so a database written before PAMv2's
// Phase 3, step 2 leaves nothing of the agent broker's behind in public.
func TestBrokerTablesAreTheMigrations(t *testing.T) {
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	create := regexp.MustCompile(`(?i)CREATE TABLE(?: IF NOT EXISTS)?\s+(\w+)`)
	drop := regexp.MustCompile(`(?i)DROP TABLE(?: IF EXISTS)?\s+(\w+)`)
	made := map[string]bool{}
	for _, e := range entries {
		if strings.TrimSuffix(e.Name(), ".sql") > legacyLast {
			continue // after the move: such a database has not applied it
		}
		b, err := migrationFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range create.FindAllStringSubmatch(string(b), -1) {
			made[strings.ToLower(m[1])] = true
		}
		for _, m := range drop.FindAllStringSubmatch(string(b), -1) {
			delete(made, strings.ToLower(m[1]))
		}
	}
	listed := map[string]bool{}
	for _, name := range brokerTables {
		listed[name] = true
		if !made[name] {
			t.Errorf("%s is in brokerTables but no migration creates it", name)
		}
	}
	for name := range made {
		if !listed[name] {
			t.Errorf("a migration creates %s, which brokerTables does not move", name)
		}
	}
}
