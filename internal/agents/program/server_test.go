package program

import (
	"net/http"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/config"
)

// Both listeners carry the time bounds of gap G39 and deliberately no
// WriteTimeout, which would cut a long brokered execution's response.
func TestHTTPServerTimeouts(t *testing.T) {
	s := newHTTPServer(":0", nil)
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.IdleTimeout <= 0 {
		t.Fatalf("timeouts not set: %+v", s)
	}
	if s.WriteTimeout != 0 {
		t.Fatal("WriteTimeout would cut long executions")
	}
}

// One binary (PAMv2's Phase 7): the agent broker runs in pam-server alone, so
// Run refuses to start without what pam-server gives it (the server's door,
// inventory, trail and listener), before it opens anything, and names the
// setting that runs it there.
func TestRunNeedsPamServer(t *testing.T) {
	noop := func(http.Handler) {}
	for name, o := range map[string]Options{
		"nothing":                     {},
		"a listener and nothing else": {Mount: noop},
	} {
		err := Run(t.Context(), &config.Config{DatabaseURL: "memory"}, o)
		if err == nil || !strings.Contains(err.Error(), "runs in pam-server") || !strings.Contains(err.Error(), "PAM_POLICY_FILE") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
