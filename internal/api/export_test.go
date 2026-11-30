package api

// SetRolePasswordForTest replaces the generator of ephemeral role passwords
// (Phase 35), so a test knows each one and can prove it never leaves the call.
// It returns the function that puts the real generator back.
func SetRolePasswordForTest(f func() string) (restore func()) {
	old := newRolePassword
	newRolePassword = f
	return func() { newRolePassword = old }
}

// SetRotationPasswordForTest replaces the generator of rotated passwords
// (Phase 36), so a test knows each one and can prove it never leaves the
// rotation. It returns the function that puts the real generator back.
func SetRotationPasswordForTest(f func() string) (restore func()) {
	old := newRotationPassword
	newRotationPassword = f
	return func() { newRotationPassword = old }
}

// RandomPasswordForTest exposes the generator's draw for its shape test.
func RandomPasswordForTest(n int) string { return randomPassword(n) }

// RefreshLeaseFor and RefreshWaitFor expose how long a login's refresh lease
// lasts and how long a call waits for one (gap G56).
var (
	RefreshLeaseFor = refreshLeaseFor
	RefreshWaitFor  = refreshWaitFor
)

// IssAccepted exposes the RFC 9207 check of an authorization response
// (Phase 56) for its table test.
var IssAccepted = issAccepted
