package api_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/winrm"
)

// denyGuard compiles a guard for the tests, failing loudly on a bad pattern.
func denyGuard(t *testing.T, patterns ...string) *cmdguard.Guard {
	t.Helper()
	g, err := cmdguard.New(patterns)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// blockedAudit reports whether a command.blocked event naming pattern was
// recorded for the given target.
func blockedAudit(t *testing.T, st store.Store, target, pattern string) bool {
	t.Helper()
	events, err := st.ListAudit(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Action == "command.blocked" &&
			strings.Contains(e.Detail, "target:"+target) &&
			strings.Contains(e.Detail, "pattern:"+pattern) {
			return true
		}
	}
	return false
}

// TestWinRMRunCommandBlocked proves the REST WinRM endpoint honors the command
// denylist: the command is refused with 403, the audit records it with the
// matched pattern, and — the point of the fix — it never reaches the target.
// Before Phase 38 the guard lived only in the session proxies, so a pattern
// blocked for an operator's `ssh target "cmd"` ran freely through this endpoint.
func TestWinRMRunCommandBlocked(t *testing.T) {
	fake := &fakeWinRM{result: winrm.Result{Stdout: "should never run", ExitCode: 0}}
	srv, st := newTestServerOpts(t, nil, api.Options{
		WinRM:        fake,
		RecordingDir: t.TempDir(),
		CommandGuard: denyGuard(t, `(?i)format\s+c:`),
	})

	_, data := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "win-guard", "host": "10.0.0.5", "port": 5986, "os_type": "windows", "protocol": "winrm",
	})
	targetID := int64(jsonMap(t, data)["id"].(float64))
	if code, body := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{
		"target_id": targetID, "username": "Administrator", "secret": "vaulted-pw",
	}); code != http.StatusCreated {
		t.Fatalf("seed credential: %d %s", code, body)
	}

	runURL := fmt.Sprintf("/api/targets/%d/winrm", targetID)
	if code, body := do(t, srv, http.MethodPost, runURL, testAPIKey,
		map[string]any{"command": "format C: /q"}); code != http.StatusForbidden {
		t.Fatalf("blocked command: status %d body %s, want 403", code, body)
	}
	if fake.gotCmd != "" {
		t.Fatalf("the blocked command reached the target: %q", fake.gotCmd)
	}
	if fake.gotPass != "" {
		t.Fatal("the credential was decrypted for a command that was refused")
	}
	if !blockedAudit(t, st, "win-guard", `(?i)format\s+c:`) {
		t.Fatal("no command.blocked audit event for the refused WinRM run")
	}

	// A command that matches nothing still runs.
	if code, body := do(t, srv, http.MethodPost, runURL, testAPIKey,
		map[string]any{"command": "whoami"}); code != http.StatusOK {
		t.Fatalf("allowed command: status %d body %s, want 200", code, body)
	}
	if fake.gotCmd != "whoami" {
		t.Fatalf("runner got %q, want whoami", fake.gotCmd)
	}
}

// TestWinRMRunCommandAllowList proves Phase 131's allow-mode on the shared
// guardCommand path: an allow-listed command runs, one matching neither list
// is refused (never denylisted, but not on the allow-list either), and a
// command matching both lists is still refused — deny wins.
func TestWinRMRunCommandAllowList(t *testing.T) {
	fake := &fakeWinRM{result: winrm.Result{Stdout: "ok", ExitCode: 0}}
	srv, st := newTestServerOpts(t, nil, api.Options{
		WinRM:             fake,
		RecordingDir:      t.TempDir(),
		CommandGuard:      denyGuard(t, `(?i)format\s+c:`),
		CommandAllowGuard: denyGuard(t, `^whoami$`, `(?i)format\s+c:`),
	})

	_, data := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "win-allow", "host": "10.0.0.5", "port": 5986, "os_type": "windows", "protocol": "winrm",
	})
	targetID := int64(jsonMap(t, data)["id"].(float64))
	if code, body := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{
		"target_id": targetID, "username": "Administrator", "secret": "vaulted-pw",
	}); code != http.StatusCreated {
		t.Fatalf("seed credential: %d %s", code, body)
	}
	runURL := fmt.Sprintf("/api/targets/%d/winrm", targetID)

	// Allow-listed: runs.
	if code, body := do(t, srv, http.MethodPost, runURL, testAPIKey,
		map[string]any{"command": "whoami"}); code != http.StatusOK {
		t.Fatalf("allow-listed command: status %d body %s, want 200", code, body)
	}
	if fake.gotCmd != "whoami" {
		t.Fatalf("runner got %q, want whoami", fake.gotCmd)
	}

	// Matches neither list: refused, even though it was never denylisted.
	if code, body := do(t, srv, http.MethodPost, runURL, testAPIKey,
		map[string]any{"command": "ipconfig /all"}); code != http.StatusForbidden {
		t.Fatalf("not-on-allow-list command: status %d body %s, want 403", code, body)
	}
	if !blockedAudit(t, st, "win-allow", "not-allowed") {
		t.Fatal("no command.blocked(not-allowed) audit event")
	}

	// Matches BOTH lists: deny must still win.
	if code, body := do(t, srv, http.MethodPost, runURL, testAPIKey,
		map[string]any{"command": "format C: /q"}); code != http.StatusForbidden {
		t.Fatalf("deny-must-win command: status %d body %s, want 403", code, body)
	}
	if !blockedAudit(t, st, "win-allow", `(?i)format\s+c:`) {
		t.Fatal("no command.blocked audit event for the deny-pattern match")
	}
	if fake.gotCmd != "whoami" {
		t.Fatalf("a refused command reached the target; runner last saw %q", fake.gotCmd)
	}
}
