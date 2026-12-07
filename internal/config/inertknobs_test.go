package config_test

import (
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/config"
)

// TestRetiredBrokerSettingsRefuseTheStart (PAMv2's Phase 5): this server's
// own broker gave way to the agent broker, so its settings govern nothing,
// and a setting that governs nothing must not read to an operator as a
// control. Each one still set refuses the start, naming what replaced it;
// the three keys of its old chain, which is still read, do not.
func TestRetiredBrokerSettingsRefuseTheStart(t *testing.T) {
	base := map[string]string{
		"PAM_MASTER_KEY":   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"PAM_API_KEY":      "k",
		"PAM_DATABASE_URL": "memory",
	}
	for k, v := range base {
		t.Setenv(k, v)
	}
	for _, name := range []string{
		"PAM_BROKER_POLICY_FILE", "PAM_BROKER_TOKEN_TTL_MIN", "PAM_BROKER_MAX_ARG_BYTES",
		"PAM_BROKER_MAX_RESULT_BYTES", "PAM_BROKER_BUDGET_PER_DAY", "PAM_BROKER_RATE_PER_MIN",
		"PAM_BROKER_AUDIT_CHECKPOINT_EVERY", "PAM_BROKER_TRUST_DOMAIN_JWKS", "PAM_BROKER_TRUST_DOMAIN",
		"PAM_BROKER_AUDIENCE", "PAM_BROKER_MAX_DELEGATION_DEPTH", "PAM_BROKER_REQUIRE_ENROLLED_SVID",
		"PAM_BROKER_REQUIRE_KNOWN_OWNER", "PAM_BROKER_POSTURE_REQUIRED", "PAM_BROKER_REQUIRE_POP",
		"PAM_BROKER_MAX_CALLS_PER_TOKEN", "PAM_BROKER_PUBLIC_URL", "PAM_BROKER_TOKEN_EXCHANGE",
		"PAM_BROKER_EXCHANGE_TTL_MIN", "PAM_BROKER_TOKEN_SIGN_SEED",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "1")
			_, err := config.Load()
			if err == nil || !strings.Contains(err.Error(), name+": this server's own broker gave way to the agent broker") {
				t.Fatalf("want the start refused, naming %s: %v", name, err)
			}
		})
	}
	t.Setenv("PAM_BROKER_AUDIT_KEY", "a2V5")
	t.Setenv("PAM_BROKER_AUDIT_SIGN_SEED", "c2VlZA==")
	t.Setenv("PAM_BROKER_AUDIT_SIGN_PREV", "")
	if _, err := config.Load(); err != nil {
		t.Fatalf("the old chain's keys are still read, not refused: %v", err)
	}
}
