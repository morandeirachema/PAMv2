package api

// SetRolePasswordForTest replaces the generator of ephemeral role passwords
// (Phase 35), so a test knows each one and can prove it never leaves the call.
// It returns the function that puts the real generator back.
func SetRolePasswordForTest(f func() string) (restore func()) {
	old := newRolePassword
	newRolePassword = f
	return func() { newRolePassword = old }
}
