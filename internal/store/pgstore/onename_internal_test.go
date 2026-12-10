package pgstore

import (
	"regexp"
	"slices"
	"testing"
)

// TestOneNameCoversEveryClash holds Phase 9's three lists in step: every table
// pam_name_clashes() (0082) reports a clash in has a statement -one-name can
// resolve it with, and 0083 renames it; nothing is listed that cannot be
// resolved, and nothing is renamed without its clashes being checked first.
func TestOneNameCoversEveryClash(t *testing.T) {
	read := func(name string) string {
		b, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	listed := map[string]bool{}
	for _, m := range regexp.MustCompile(`SELECT '([a-z_]+)'`).FindAllStringSubmatch(read("0082_name_clashes.sql"), -1) {
		listed[m[1]] = true
	}
	if len(listed) == 0 {
		t.Fatal("0082 lists no table; has its shape changed?")
	}
	renames := read("0083_one_name_per_person.sql")
	for table := range listed {
		if _, ok := oneNameKeep[table]; !ok {
			t.Errorf("pam_name_clashes() lists %s, which -one-name cannot resolve", table)
		}
		if !regexp.MustCompile(`UPDATE ` + table + ` +SET`).MatchString(renames) {
			t.Errorf("pam_name_clashes() lists %s, which 0083 does not rename", table)
		}
	}
	var keep []string
	for table := range oneNameKeep {
		keep = append(keep, table)
		if !listed[table] {
			t.Errorf("-one-name resolves %s, which pam_name_clashes() never lists", table)
		}
	}
	slices.Sort(keep)
	if len(keep) != len(listed) {
		t.Errorf("-one-name resolves %v; 0082 lists %d tables", keep, len(listed))
	}
}
