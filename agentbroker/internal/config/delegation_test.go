package config

import "testing"

// Phase 31: the delegation window defaults to an hour and is bounded to a day.
func TestDelegationMaxMin(t *testing.T) {
	setMinimal(t)
	cfg, err := Load()
	if err != nil || cfg.DelegationMaxMin != 60 {
		t.Fatalf("default: %+v %v", cfg, err)
	}
	for _, bad := range []string{"0", "1441", "x"} {
		t.Setenv("PAM_DELEGATION_MAX_MIN", bad)
		if _, err := Load(); err == nil {
			t.Fatalf("PAM_DELEGATION_MAX_MIN=%s accepted", bad)
		}
	}
	t.Setenv("PAM_DELEGATION_MAX_MIN", "15")
	if cfg, err := Load(); err != nil || cfg.DelegationMaxMin != 15 {
		t.Fatalf("15: %+v %v", cfg, err)
	}
}
