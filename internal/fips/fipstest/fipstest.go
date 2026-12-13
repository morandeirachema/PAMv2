// Package fipstest lets a test that needs an algorithm the FIPS build
// refuses say so (PAMv2's Phase 22): under GODEBUG=fips140=only it is skipped,
// by name and with the reason, instead of failing.
package fipstest

import (
	"crypto/fips140"
	"testing"
)

// Skip skips t in the FIPS build's enforcing mode, naming what it needs.
func Skip(t testing.TB, needs string) {
	t.Helper()
	if fips140.Enforced() {
		t.Skipf("refused by the FIPS build: %s", needs)
	}
}
