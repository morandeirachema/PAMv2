package api_test

import (
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
)

// TestTheDeploymentAnswersOnlyItsOwnNetworks is Phase 313, after BeyondTrust
// Pathfinder 26.09's IP allowlisting. With PAM_SOURCE_ALLOWLIST set, a
// request from outside it is refused on every route — sign-in included, so a
// network that may not reach PAMv1 cannot try a password — except the health
// probes and the break-glass key. A scan writes one audit row a minute, not
// one per request. From inside the list nothing changes.
func TestTheDeploymentAnswersOnlyItsOwnNetworks(t *testing.T) {
	// The test client connects from 127.0.0.1, which 10.9.0.0/16 excludes.
	srv, st := newTestServerOpts(t, nil, api.Options{SourceAllowlist: "10.9.0.0/16, 192.0.2.0/24"})
	for _, tc := range []struct{ method, path, key string }{
		{http.MethodGet, "/api/me", testAPIKey},
		{http.MethodGet, "/api/targets", testAPIKey},
		{http.MethodPost, "/api/login", ""},
		{http.MethodGet, "/v1/app-secrets/1", ""},
	} {
		if code, data := do(t, srv, tc.method, tc.path, tc.key, nil); code != http.StatusForbidden {
			t.Errorf("%s %s from outside the allowlist: %d %s, want 403", tc.method, tc.path, code, data)
		}
	}
	if code, _ := do(t, srv, http.MethodGet, "/healthz", "", nil); code != http.StatusOK {
		t.Errorf("/healthz from outside the allowlist: %d, want 200 (a probe asks from wherever it runs)", code)
	}
	if code, data := do(t, srv, http.MethodGet, "/api/me", breakGlassKey, nil); code != http.StatusOK {
		t.Errorf("the break-glass key from outside the allowlist: %d %s, want 200", code, data)
	}
	if n := len(auditRows(t, st, "access.source_denied")); n != 1 {
		t.Errorf("four refusals from one source wrote %d access.source_denied rows, want 1 (once a minute)", n)
	}
	auditHas(t, st, "access.source_denied", "reason:source-network-not-allowed")

	inside, _ := newTestServerOpts(t, nil, api.Options{SourceAllowlist: "127.0.0.0/8"})
	if code, data := do(t, inside, http.MethodGet, "/api/me", testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("from inside the allowlist: %d %s", code, data)
	}
}
