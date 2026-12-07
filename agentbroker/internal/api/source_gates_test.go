package api_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	servermem "github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestAPersonsNetworkAndDeviceHoldHere proves that the networks and the
// device a person's row allows hold on both of this program's human doors,
// the REST API and the administrators' MCP, as they hold in the server
// (PAMv2's Phase 4): a person resolved by the server's resolver brings their
// IP allowlist and device binding, and a request from anywhere else is 403
// and audited under their name.
func TestAPersonsNetworkAndDeviceHoldHere(t *testing.T) {
	ctx := context.Background()
	people := servermem.New()
	for _, u := range []serverstore.User{
		{Username: "nia", Role: "auditor", IPAllowlist: "10.0.0.0/8", TokenHash: auth.TokenHash("nia-token")},
		{Username: "dev", Role: "auditor", DeviceFingerprint: "fp-1", TokenHash: auth.TokenHash("dev-token")},
	} {
		if err := people.CreateUser(ctx, &u); err != nil {
			t.Fatal(err)
		}
	}
	h := newMCPHarnessWith(t, adminMCPPolicy, func(o *api.Options) {
		o.AdminMCP, o.TrustedProxyHops, o.DeviceHeader = true, 1, "X-Client-Fingerprint"
	})
	h.resolver.Over(people, people)
	st := h.st
	call := func(method, path, key, from, device string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		req.Header.Set("X-API-Key", key)
		req.Header.Set("X-Forwarded-For", from)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if device != "" {
			req.Header.Set("X-Client-Fingerprint", device)
		}
		rec := httptest.NewRecorder()
		h.server.Handler().ServeHTTP(rec, req)
		return rec.Code
	}

	for _, door := range []struct{ method, path string }{{http.MethodGet, "/api/audit"}, {http.MethodPost, "/admin/mcp"}} {
		if code := call(door.method, door.path, "nia-token", "192.0.2.7", ""); code != http.StatusForbidden {
			t.Errorf("%s %s from outside the allowlist: %d, want 403", door.method, door.path, code)
		}
		if code := call(door.method, door.path, "dev-token", "10.1.2.3", "fp-2"); code != http.StatusForbidden {
			t.Errorf("%s %s from another device: %d, want 403", door.method, door.path, code)
		}
		if code := call(door.method, door.path, "dev-token", "10.1.2.3", ""); code != http.StatusForbidden {
			t.Errorf("%s %s with no device: %d, want 403", door.method, door.path, code)
		}
	}
	if code := call(http.MethodGet, "/api/audit", "nia-token", "10.1.2.3", ""); code != http.StatusOK {
		t.Errorf("from inside the allowlist: %d, want 200", code)
	}
	if code := call(http.MethodGet, "/api/audit", "dev-token", "192.0.2.7", "fp-1"); code != http.StatusOK {
		t.Errorf("from the enrolled device: %d, want 200", code)
	}
	if code := call(http.MethodGet, "/api/audit", adminKey, "192.0.2.7", ""); code != http.StatusOK {
		t.Errorf("the bootstrap key has no row to restrict it: %d, want 200", code)
	}

	evs, err := st.ListAudit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	var ip, device int
	for _, e := range evs {
		if e.Action == "auth.denied" && e.Actor == "nia" && strings.Contains(e.Detail, "reason:source-ip-not-allowed") {
			ip++
		}
		if e.Action == "auth.denied" && e.Actor == "dev" && strings.Contains(e.Detail, "reason:device-not-trusted") {
			device++
		}
	}
	if ip != 2 || device != 4 {
		t.Fatalf("audited refusals: %d by network, %d by device; want 2 and 4", ip, device)
	}
}
