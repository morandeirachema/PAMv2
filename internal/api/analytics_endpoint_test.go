package api_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/analytics"
	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestAnalyticsRiskEndpoint proves GET /api/analytics/risk scores the audit trail
// and enforces CapReadAudit (an auditor may read it, a plain user may not).
func TestAnalyticsRiskEndpoint(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})

	// Two break-glass accesses for one actor → a critical finding.
	for i := 0; i < 2; i++ {
		if err := st.AppendAudit(context.Background(), &store.AuditEvent{Actor: "mallory", Action: "breakglass.access"}); err != nil {
			t.Fatal(err)
		}
	}

	status, data := do(t, srv, http.MethodGet, "/api/analytics/risk?min_level=high", testAPIKey, nil)
	if status != http.StatusOK {
		t.Fatalf("risk endpoint: %d %s", status, data)
	}
	m := jsonMap(t, data)
	findings, _ := m["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("want 1 high+ finding, got %d: %s", len(findings), data)
	}
	f := findings[0].(map[string]any)
	if f["actor"] != "mallory" || f["level"] != "critical" {
		t.Fatalf("finding = %v, want mallory/critical", f)
	}

	// RBAC: an auditor may read, a plain user may not.
	auditorTok := seedUser(t, srv, "theo", "auditor")
	if s, _ := do(t, srv, http.MethodGet, "/api/analytics/risk", auditorTok, nil); s != http.StatusOK {
		t.Fatalf("auditor should read analytics, got %d", s)
	}
	userTok := seedUser(t, srv, "uma", "user")
	if s, _ := do(t, srv, http.MethodGet, "/api/analytics/risk", userTok, nil); s != http.StatusForbidden {
		t.Fatalf("a plain user must not read analytics, got %d", s)
	}
}

// TestAnalyticsWindowCapped proves an oversized ?window_min= is clamped, so a
// single request can't be made to score the entire audit history.
func TestAnalyticsWindowCapped(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})
	status, data := do(t, srv, http.MethodGet, "/api/analytics/risk?window_min=99999999", testAPIKey, nil)
	if status != http.StatusOK {
		t.Fatalf("status %d: %s", status, data)
	}
	const maxMinutes = 7 * 24 * 60 // matches maxAnalyticsWindow
	if wm := int(jsonMap(t, data)["window_minutes"].(float64)); wm > maxMinutes {
		t.Fatalf("window_minutes not capped: got %d, want <= %d", wm, maxMinutes)
	}
}

// TestAnalyticsSeesAVaultSweep proves the coupling Phase 293 rests on: the
// audit rows the REAL reveal and checkout routes write are the rows the engine
// reads. Seven different secrets leave the vault through the API — six
// revealed, one checked out — and the risk endpoint names it.
func TestAnalyticsSeesAVaultSweep(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})
	var creds []int64
	for i := 0; i < 7; i++ {
		creds = append(creds, seedTargetCred(t, srv, "ssh", "", fmt.Sprintf("secret-%d", i)))
	}
	for _, id := range creds[:6] {
		if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", id), testAPIKey, nil); code != http.StatusOK {
			t.Fatalf("reveal %d: status %d body %s", id, code, body)
		}
	}
	// Reading one of them again must not widen the sweep.
	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", creds[0]), testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("repeat reveal: status %d body %s", code, body)
	}
	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/checkout", creds[6]), testAPIKey, map[string]any{"reason": "maintenance"}); code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("checkout: status %d body %s", code, body)
	}

	status, data := do(t, srv, http.MethodGet, "/api/analytics/risk", testAPIKey, nil)
	if status != http.StatusOK {
		t.Fatalf("risk endpoint: %d %s", status, data)
	}
	findings, _ := jsonMap(t, data)["findings"].([]any)
	for _, raw := range findings {
		f := raw.(map[string]any)
		signals, _ := f["signals"].([]any)
		for _, rs := range signals {
			s := rs.(map[string]any)
			if s["name"] != "vault_sweep" {
				continue
			}
			// Seven distinct, limit five: two past it.
			if s["count"].(float64) != 2 || s["points"].(float64) != 30 {
				t.Fatalf("vault_sweep = %v, want count 2 points 30", s)
			}
			return
		}
	}
	t.Fatalf("no vault_sweep signal after seven distinct secrets left the vault: %s", data)
}

// TestMintingIdentitiesThroughTheAPIIsScored is Phase 304 end to end: the
// identities are keyed through the real routes, so what the engine parses is
// the audit detail those handlers actually write. An administrator creates
// five accounts and rotates one of their tokens — five identities, two past
// the limit of three — and the risk endpoint says so, naming the signal.
func TestMintingIdentitiesThroughTheAPIIsScored(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})
	adminTok := seedUser(t, srv, "mallory", "admin")

	var firstID float64
	for i := 0; i < 5; i++ {
		status, data := do(t, srv, http.MethodPost, "/api/users", adminTok,
			map[string]any{"username": fmt.Sprintf("spare%d", i), "role": "user"})
		if status != http.StatusCreated {
			t.Fatalf("create user %d: %d %s", i, status, data)
		}
		if i == 0 {
			firstID, _ = jsonMap(t, data)["id"].(float64)
		}
	}
	// Rotating the token of an account already counted adds no identity.
	if status, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/users/%d/token", int64(firstID)), adminTok, nil); status != http.StatusOK {
		t.Fatalf("rotate token: %d %s", status, data)
	}

	status, data := do(t, srv, http.MethodGet, "/api/analytics/risk", testAPIKey, nil)
	if status != http.StatusOK {
		t.Fatalf("risk endpoint: %d %s", status, data)
	}
	findings, _ := jsonMap(t, data)["findings"].([]any)
	var got map[string]any
	for _, raw := range findings {
		f := raw.(map[string]any)
		if f["actor"] != "mallory" {
			continue
		}
		for _, rs := range f["signals"].([]any) {
			if s := rs.(map[string]any); s["name"] == "access_minting" {
				got = s
			}
		}
	}
	if got == nil {
		t.Fatalf("mallory carries no access_minting signal: %s", data)
	}
	if got["count"] != float64(2) || got["points"] != float64(20) {
		t.Fatalf("access_minting = %v, want count 2 points 20", got)
	}
}

// TestTheSignalReferenceIsServedAndGuarded is Phase 305 over the API: the
// catalog comes back whole, every signal a finding can carry is in it with
// steps that end in a verification, and it takes read_audit like the scores.
func TestTheSignalReferenceIsServedAndGuarded(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})
	status, data := do(t, srv, http.MethodGet, "/api/analytics/signals", testAPIKey, nil)
	if status != http.StatusOK {
		t.Fatalf("signal reference: %d %s", status, data)
	}
	m := jsonMap(t, data)
	if m["attack_version"] == "" || m["attack_version"] == nil {
		t.Fatalf("no attack_version: %s", data)
	}
	byName := map[string]map[string]any{}
	for _, raw := range m["signals"].([]any) {
		s := raw.(map[string]any)
		byName[s["name"].(string)] = s
	}
	sweep := byName["vault_sweep"]
	if sweep == nil {
		t.Fatalf("vault_sweep is not in the reference: %s", data)
	}
	if sweep["theme"] != "indicator_of_attack" || sweep["attack"].(map[string]any)["id"] != "T1555" {
		t.Fatalf("vault_sweep = %v", sweep)
	}
	steps := sweep["remediation"].([]any)
	if last, _ := steps[len(steps)-1].(string); len(steps) < 3 || last[:8] != "Verify: " {
		t.Fatalf("vault_sweep steps do not end in a verification: %v", steps)
	}

	// A finding's own signals carry the short form, and name an entry here.
	for i := 0; i < 2; i++ {
		if err := st.AppendAudit(context.Background(), &store.AuditEvent{Actor: "mallory", Action: "breakglass.access"}); err != nil {
			t.Fatal(err)
		}
	}
	_, data = do(t, srv, http.MethodGet, "/api/analytics/risk", testAPIKey, nil)
	sig := jsonMap(t, data)["findings"].([]any)[0].(map[string]any)["signals"].([]any)[0].(map[string]any)
	if sig["theme"] != "risky_behavior" || sig["attack"] != "T1078" {
		t.Fatalf("finding signal = %v, want risky_behavior / T1078", sig)
	}
	if byName[sig["name"].(string)] == nil {
		t.Fatalf("finding signal %v has no reference entry", sig["name"])
	}

	userTok := seedUser(t, srv, "uma", "user")
	if s, _ := do(t, srv, http.MethodGet, "/api/analytics/signals", userTok, nil); s != http.StatusForbidden {
		t.Fatalf("a plain user must not read the signal reference, got %d", s)
	}
	auditorTok := seedUser(t, srv, "theo", "auditor")
	if s, _ := do(t, srv, http.MethodGet, "/api/analytics/signals", auditorTok, nil); s != http.StatusOK {
		t.Fatalf("an auditor should read the signal reference, got %d", s)
	}
}
