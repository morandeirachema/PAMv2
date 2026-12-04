package jwtid

import "time"

// AdvanceClockForTest moves the verifier's clock forward so the refresh
// window can be crossed without sleeping. Test-only (export_test.go is
// compiled into the package's own test binary and nothing else).
func AdvanceClockForTest(v *Verifier, d time.Duration) {
	base := v.now()
	v.now = func() time.Time { return base.Add(d) }
}
