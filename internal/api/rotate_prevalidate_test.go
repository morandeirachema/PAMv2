package api_test

// rotate_prevalidate_test.go covers Phase 292: with PAM_ROTATE_PREVALIDATE a
// rotation checks every declared consumer of the account BEFORE it changes
// anything, and a consumer that is not ready stops it with the target, the
// vault and the consumers all exactly as they were.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/rotate"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/winrm"
)

// winrmCall is one command the scripted runner was asked to run, and as whom.
type winrmCall struct {
	host, user, pass, cmd string
}

// scriptedWinRM is a WinRM runner whose answer depends on the host, so one
// consumer can be down while another is up. It records every call in order,
// which is what lets a test say "the probe came before the password change".
type scriptedWinRM struct {
	mu       sync.Mutex
	calls    []winrmCall
	downHost map[string]error // host → transport/login error
	exitFor  map[string]int   // command prefix → exit code
}

// Run records the call and answers from the script.
func (f *scriptedWinRM) Run(_ context.Context, host string, _ int, user, password, command string) (winrm.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, winrmCall{host, user, password, command})
	if err, down := f.downHost[host]; down {
		return winrm.Result{}, err
	}
	for prefix, code := range f.exitFor {
		if strings.HasPrefix(command, prefix) {
			return winrm.Result{ExitCode: code}, nil
		}
	}
	return winrm.Result{}, nil
}

// seen returns a copy of the calls so far.
func (f *scriptedWinRM) seen() []winrmCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]winrmCall(nil), f.calls...)
}

// prevalidateServer builds a server with pre-validation on (or off) and one
// ssh credential holding "original-secret".
func prevalidateServer(t *testing.T, on bool, fake winrm.Runner, extra func(*api.Options)) (*httptest.Server, store.Store, *fakeConnector, int64) {
	t.Helper()
	fc := &fakeConnector{}
	opts := api.Options{
		Rotators:          map[string]rotate.Rotator{"ssh": fc},
		Verifiers:         map[string]rotate.Verifier{"ssh": fc},
		WinRM:             fake,
		RotatePrevalidate: on,
	}
	if extra != nil {
		extra(&opts)
	}
	srv, st := newTestServerOpts(t, nil, opts)
	credID := seedTargetCred(t, srv, "ssh", "", "original-secret")
	return srv, st, fc, credID
}

// declareDep declares one consumer of credID.
func declareDep(t *testing.T, srv *httptest.Server, credID int64, body map[string]any) {
	t.Helper()
	if code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/dependencies", credID), testAPIKey, body); code != http.StatusCreated {
		t.Fatalf("declare dependency %v: status %d body %s", body, code, data)
	}
}

// auditRows returns every audit row with the given action.
func auditRows(t *testing.T, st store.Store, action string) []store.AuditEvent {
	t.Helper()
	events, err := st.ListAudit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.AuditEvent
	for _, e := range events {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// TestPrevalidationRefusesBeforeAnythingChanges is the phase in one test. Two
// consumers, one on a host that is down. The rotation is refused, and
// "refused" is proven by what did NOT happen: the target's password was never
// changed, the vault still returns the original secret, and no consumer — not
// even the healthy one — was sent an update.
func TestPrevalidationRefusesBeforeAnythingChanges(t *testing.T) {
	fake := &scriptedWinRM{downHost: map[string]error{"app-02": errors.New("dial tcp: connection refused")}}
	srv, st, fc, credID := prevalidateServer(t, true, fake, nil)
	declareDep(t, srv, credID, map[string]any{"kind": "windows_service", "host": "app-01", "name": "Billing"})
	declareDep(t, srv, credID, map[string]any{"kind": "scheduled_task", "host": "app-02", "name": "Nightly"})

	code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", credID), testAPIKey, nil)
	if code != http.StatusFailedDependency {
		t.Fatalf("rotate with a down consumer: status %d body %s, want 424", code, body)
	}
	if !strings.Contains(string(body), "Nightly") || !strings.Contains(string(body), "app-02") {
		t.Fatalf("the refusal does not name the consumer that stopped it: %s", body)
	}
	if strings.Contains(string(body), "Billing") {
		t.Fatalf("the refusal names a healthy consumer: %s", body)
	}

	// The target was never asked to change its password.
	if got := fc.newSecret(); got != "" {
		t.Fatalf("the target's password was changed (%q) by a rotation that was refused", got)
	}
	// The vault still holds the secret that still works.
	code, body = do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/reveal", credID), testAPIKey, nil)
	if code != http.StatusOK || jsonMap(t, body)["secret"] != "original-secret" {
		t.Fatalf("vaulted secret after a refused rotation: status %d body %s", code, body)
	}
	// Nothing but read-only probes reached any host — and they carried the
	// CURRENT secret, since no new one exists yet.
	for _, c := range fake.seen() {
		if strings.Contains(c.cmd, "config") || strings.Contains(c.cmd, "/Change") || strings.Contains(c.cmd, "set apppool") {
			t.Fatalf("an update command ran during a refused rotation: %q", c.cmd)
		}
		if c.pass != "original-secret" {
			t.Fatalf("a probe logged on with %q, want the current secret", c.pass)
		}
	}

	// The trail says why, and does not claim an attempt that never happened.
	rows := auditRows(t, st, "credential.rotate_prevalidation_failed")
	if len(rows) != 1 {
		t.Fatalf("credential.rotate_prevalidation_failed rows = %d, want 1", len(rows))
	}
	if d := rows[0].Detail; !strings.Contains(d, "checked:2") || !strings.Contains(d, "failed:1") ||
		!strings.Contains(d, `scheduled_task:"Nightly"@"app-02"`) || !strings.Contains(d, "unreachable-or-login-refused") {
		t.Fatalf("pre-validation audit detail = %q", d)
	}
	if strings.Contains(rows[0].Detail, "connection refused") {
		t.Fatal("the remote end's error text reached the audit trail")
	}
	for _, action := range []string{"credential.rotate_started", "credential.rotate_failed", "credential.rotate", "credential.dependency_updated"} {
		if n := len(auditRows(t, st, action)); n != 0 {
			t.Fatalf("%s rows = %d after a refused rotation, want 0", action, n)
		}
	}
}

// TestPrevalidationPassesThenRotates proves the order when every consumer is
// ready: each is probed with the current secret, THEN the target changes,
// THEN each is updated with the new secret.
func TestPrevalidationPassesThenRotates(t *testing.T) {
	fake := &scriptedWinRM{}
	srv, st, fc, credID := prevalidateServer(t, true, fake, nil)
	declareDep(t, srv, credID, map[string]any{"kind": "windows_service", "host": "app-01", "name": "Billing"})
	declareDep(t, srv, credID, map[string]any{"kind": "iis_apppool", "host": "web-01", "name": "Portal"})

	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", credID), testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("rotate: status %d body %s", code, body)
	}
	newSecret := fc.newSecret()
	if newSecret == "" {
		t.Fatal("rotation did not change the target")
	}
	calls := fake.seen()
	if len(calls) != 4 {
		t.Fatalf("WinRM calls = %d (%v), want 2 probes then 2 updates", len(calls), calls)
	}
	for i, c := range calls[:2] {
		if c.pass != "original-secret" {
			t.Fatalf("probe %d logged on with %q, want the current secret", i, c.pass)
		}
		if strings.Contains(c.cmd, newSecret) {
			t.Fatalf("probe %d carried the new secret", i)
		}
	}
	if !strings.HasPrefix(calls[0].cmd, `sc.exe qc "Billing"`) || !strings.Contains(calls[1].cmd, `appcmd.exe list apppool "Portal"`) {
		t.Fatalf("probes = %q, %q", calls[0].cmd, calls[1].cmd)
	}
	for i, c := range calls[2:] {
		if !strings.Contains(c.cmd, newSecret) || c.pass != newSecret {
			t.Fatalf("update %d did not carry the new secret", i)
		}
	}
	rows := auditRows(t, st, "credential.rotate_prevalidated")
	if len(rows) != 1 || !strings.Contains(rows[0].Detail, "checked:2") {
		t.Fatalf("credential.rotate_prevalidated rows = %v", rows)
	}
	if n := len(auditRows(t, st, "credential.dependency_updated")); n != 2 {
		t.Fatalf("credential.dependency_updated rows = %d, want 2", n)
	}
}

// TestPrevalidationRefusesAMissingConsumer: the host answers, the account logs
// on, and the service is simply not there (sc.exe's 1060). That is a consumer
// the update would have failed on, so it stops the rotation too.
func TestPrevalidationRefusesAMissingConsumer(t *testing.T) {
	fake := &scriptedWinRM{exitFor: map[string]int{"sc.exe qc": 1060}}
	srv, st, fc, credID := prevalidateServer(t, true, fake, nil)
	declareDep(t, srv, credID, map[string]any{"kind": "windows_service", "host": "app-01", "name": "Renamed"})

	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", credID), testAPIKey, nil); code != http.StatusFailedDependency {
		t.Fatalf("rotate: status %d body %s, want 424", code, body)
	}
	if fc.newSecret() != "" {
		t.Fatal("the target was changed although a consumer does not exist")
	}
	rows := auditRows(t, st, "credential.rotate_prevalidation_failed")
	if len(rows) != 1 || !strings.Contains(rows[0].Detail, "consumer-not-found exit:1060") {
		t.Fatalf("pre-validation audit = %v", rows)
	}
}

// TestPrevalidationIsOffByDefault pins the default: without the setting a
// down consumer does not stop a rotation — it is audited afterwards, as it
// has been since Phase 17 — and no probe is sent at all.
func TestPrevalidationIsOffByDefault(t *testing.T) {
	fake := &scriptedWinRM{downHost: map[string]error{"app-02": errors.New("down")}}
	srv, st, fc, credID := prevalidateServer(t, false, fake, nil)
	declareDep(t, srv, credID, map[string]any{"kind": "scheduled_task", "host": "app-02", "name": "Nightly"})

	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", credID), testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("rotate: status %d body %s", code, body)
	}
	if fc.newSecret() == "" {
		t.Fatal("rotation did not change the target")
	}
	for _, c := range fake.seen() {
		if strings.Contains(c.cmd, "/Query") {
			t.Fatalf("a probe ran with pre-validation off: %q", c.cmd)
		}
	}
	if n := len(auditRows(t, st, "credential.dependency_failed")); n != 1 {
		t.Fatalf("credential.dependency_failed rows = %d, want 1", n)
	}
}

// TestPrevalidationProbesAsTheManagementCredential: a consumer that names a
// management credential is probed as THAT account, because that is the account
// the update will use — probing as the service account would validate the
// wrong login.
func TestPrevalidationProbesAsTheManagementCredential(t *testing.T) {
	fake := &scriptedWinRM{}
	srv, _, _, credID := prevalidateServer(t, true, fake, nil)
	mgmtID := seedManagementCred(t, srv, `CONTOSO\svc-admin`, "admin-secret")
	declareDep(t, srv, credID, map[string]any{
		"kind": "windows_service", "host": "app-01", "name": "Billing", "management_credential_id": mgmtID,
	})

	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", credID), testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("rotate: status %d body %s", code, body)
	}
	calls := fake.seen()
	if len(calls) != 2 {
		t.Fatalf("WinRM calls = %d, want a probe and an update", len(calls))
	}
	if calls[0].user != `CONTOSO\svc-admin` || calls[0].pass != "admin-secret" || !strings.HasPrefix(calls[0].cmd, "sc.exe qc") {
		t.Fatalf("probe = %+v, want the management account running sc.exe qc", calls[0])
	}
}

// TestPrevalidationSeesCommandControl: a deny pattern that would refuse the
// UPDATE is found before the rotation, not after it. Without this the
// password changes and every consumer is then refused its update by policy.
func TestPrevalidationSeesCommandControl(t *testing.T) {
	fake := &scriptedWinRM{}
	srv, st, fc, credID := prevalidateServer(t, true, fake, func(o *api.Options) {
		o.CommandGuard = denyGuard(t, `(?i)sc\.exe\s+config`)
	})
	declareDep(t, srv, credID, map[string]any{"kind": "windows_service", "host": "app-01", "name": "Billing"})

	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", credID), testAPIKey, nil); code != http.StatusFailedDependency {
		t.Fatalf("rotate: status %d body %s, want 424", code, body)
	}
	if fc.newSecret() != "" {
		t.Fatal("the target was changed although policy would refuse the consumer's update")
	}
	if len(fake.seen()) != 0 {
		t.Fatalf("a command reached the host: %v", fake.seen())
	}
	rows := auditRows(t, st, "credential.rotate_prevalidation_failed")
	if len(rows) != 1 || !strings.Contains(rows[0].Detail, "update-blocked-by-command-control") {
		t.Fatalf("pre-validation audit = %v", rows)
	}
	// A dry run is not an attempt: no command.blocked row for a command that
	// was never going to be sent.
	if n := len(auditRows(t, st, "command.blocked")); n != 0 {
		t.Fatalf("command.blocked rows = %d for a dry run, want 0", n)
	}
}

// TestPropagationReadsTheExitCode pins the defect Phase 292 found on the way:
// the runner reports a command that ran and refused as an exit code, not an
// error, and propagation discarded it — so `sc.exe config` answering 1060 was
// audited as credential.dependency_updated.
func TestPropagationReadsTheExitCode(t *testing.T) {
	fake := &scriptedWinRM{exitFor: map[string]int{"sc.exe config": 1060}}
	srv, st, _, credID := prevalidateServer(t, false, fake, nil)
	declareDep(t, srv, credID, map[string]any{"kind": "windows_service", "host": "app-01", "name": "Gone"})

	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/rotate", credID), testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("rotate: status %d body %s", code, body)
	}
	if n := len(auditRows(t, st, "credential.dependency_updated")); n != 0 {
		t.Fatalf("credential.dependency_updated rows = %d for an update that exited 1060, want 0", n)
	}
	rows := auditRows(t, st, "credential.dependency_failed")
	if len(rows) != 1 || !strings.Contains(rows[0].Detail, "reason:command-exit exit:1060") {
		t.Fatalf("credential.dependency_failed rows = %v", rows)
	}
}
