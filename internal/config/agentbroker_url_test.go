package config_test

import (
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/config"
)

// TestAgentBrokerURL holds PAM_AGENT_BROKER_URL, where the portal sends a
// person's key to sign them on to the agent broker's console (PAMv2's Phase
// 4), to an absolute https address (http only to this machine), with no
// query, fragment or credentials.
func TestAgentBrokerURL(t *testing.T) {
	base := map[string]string{
		"PAM_MASTER_KEY":   "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"PAM_API_KEY":      "k",
		"PAM_DATABASE_URL": "memory",
	}
	for _, tc := range []struct{ url, want string }{
		{"https://agents.example.com/", ""},
		{"https://pam.example.com/broker/", ""},
		{"http://127.0.0.1:8081/", ""},
		{"http://localhost:8081/", ""},
		{"agents.example.com", "must be an absolute https URL"},
		{"ftp://agents.example.com/", "must be an absolute https URL"},
		{"http://agents.example.com/", "must use https"},
		{"https://agents.example.com/?x=1", "no query, fragment or credentials"},
		{"https://agents.example.com/#here", "no query, fragment or credentials"},
		{"https://me:pw@agents.example.com/", "no query, fragment or credentials"},
	} {
		t.Run(tc.url, func(t *testing.T) {
			for k, v := range base {
				t.Setenv(k, v)
			}
			t.Setenv("PAM_AGENT_BROKER_URL", tc.url)
			cfg, err := config.Load()
			if tc.want == "" {
				if err != nil || cfg.AgentBrokerURL != tc.url {
					t.Fatalf("refused a good address: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want a startup error containing %q, got %v", tc.want, err)
			}
		})
	}
	if config.IsOverridable("PAM_AGENT_BROKER_URL") {
		t.Fatal("where people's keys go must be set only as configuration, never from the console")
	}
}
