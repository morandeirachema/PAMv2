package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
	"github.com/morandeirachema/pamv2/internal/winrm"
)

// The gates this server's own broker proved for an agent, proved again on
// the door the agent broker uses since PAMv2's Phase 5, which runs the same
// tools: the command guard, a required justification, credential-scoped
// grants. (The double lock is proved in doublelock_machines_test.go.)

// newDoorServer is a server over an in-memory store, with its agent door.
func newDoorServer(t *testing.T, opts api.Options) (*httptest.Server, store.Store, *api.AgentDoor) {
	t.Helper()
	mk, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(mk)
	if err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	resolver, err := auth.NewResolver(st, testAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	resolver.WithProfiles(st)
	handler, err := api.New(st, v, resolver, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv, st, handler.AgentDoor()
}

// grantTo grants the target to the agent by name, scoped to one credential
// when credID is not nil.
func grantTo(t *testing.T, srv *httptest.Server, targetID int64, agent string, credID *int64) {
	t.Helper()
	body := map[string]any{"subject_type": "agent", "subject": agent}
	if credID != nil {
		body["credential_id"] = *credID
	}
	if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", targetID), testAPIKey, body); code != http.StatusCreated {
		t.Fatalf("grant: %d %s", code, d)
	}
}

func TestTheDoorKeepsTheCommandGuard(t *testing.T) {
	ctx := context.Background()

	// winrm_exec
	fake := &fakeWinRM{result: winrm.Result{Stdout: "should never run"}}
	srv, st, door := newDoorServer(t, api.Options{WinRM: fake, CommandGuard: denyGuard(t, `(?i)format\s+c:`)})
	seedWinRMTarget(t, srv, "win-01", "vaulted-pw")
	grantTo(t, srv, targetID(t, srv, "win-01"), "bot", nil)
	if _, _, err := door.Exec(ctx, "winrm_exec", "bot", "", map[string]any{"target": "win-01", "command": "format c:"}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "blocked") {
		t.Fatalf("a blocked winrm command: %v", err)
	}
	if fake.gotCmd != "" {
		t.Fatalf("a blocked command reached the host: %q", fake.gotCmd)
	}
	if !blockedAudit(t, st, "win-01", `(?i)format\s+c:`) {
		t.Fatal("no command.blocked row for the refused winrm_exec")
	}

	// ssh_exec: refused before anything is dialled.
	srv, st, door = newDoorServer(t, api.Options{CommandGuard: denyGuard(t, `rm\s+-rf`)})
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "lin-01", "host": "192.0.2.1", "port": 22, "os_type": "linux", "protocol": "ssh",
	})
	tid := int64(jsonMap(t, td)["id"].(float64))
	if code, body := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "root", "secret": "vaulted-pw"}); code != http.StatusCreated {
		t.Fatalf("seed credential: %d %s", code, body)
	}
	grantTo(t, srv, tid, "bot", nil)
	if _, _, err := door.Exec(ctx, "ssh_exec", "bot", "", map[string]any{"target": "lin-01", "command": "rm -rf /"}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "blocked") {
		t.Fatalf("a blocked ssh command: %v", err)
	}
	if !blockedAudit(t, st, "lin-01", `rm\s+-rf`) {
		t.Fatal("no command.blocked row for the refused ssh_exec")
	}
}

func TestThroughTheDoorAnAgentCannotTypeAJustification(t *testing.T) {
	ctx := context.Background()
	fake := &fakeWinRM{result: winrm.Result{Stdout: "ok\r\n"}}
	srv, st, door := newDoorServer(t, api.Options{WinRM: fake})
	seedWinRMTarget(t, srv, "win-life", "vaulted-pw")
	tid := targetID(t, srv, "win-life")
	grantTo(t, srv, tid, "deploy-bot", nil)
	call := func(approvedBy string) error {
		_, _, err := door.Exec(ctx, "winrm_exec", "deploy-bot", approvedBy, map[string]any{"target": "win-life", "command": "whoami"})
		return err
	}
	if err := call(""); err != nil {
		t.Fatalf("the agent's call before the flag: %v", err)
	}
	if code, body := do(t, srv, http.MethodPut, fmt.Sprintf("/api/targets/%d", tid), testAPIKey, map[string]any{
		"name": "win-life", "host": "10.0.0.9", "port": 5985, "os_type": "windows", "protocol": "winrm", "require_reason": true,
	}); code != http.StatusOK {
		t.Fatalf("update target: %d %s", code, body)
	}
	fake.gotCmd = ""
	if err := call(""); err == nil || !strings.Contains(err.Error(), "justification") || fake.gotCmd != "" {
		t.Fatalf("an agent's command on a target that requires a justification: %v (ran %q)", err, fake.gotCmd)
	}
	found := false
	for _, e := range auditRows(t, st, "session.denied") {
		found = found || strings.Contains(e.Detail, "target:win-life reason:justification-required via:agent-broker")
	}
	if !found {
		t.Fatal("no session.denied row for the agent's refused call")
	}
	// What stands in for the reason is a person having approved this call.
	if err := call("dana"); err != nil || fake.gotCmd != "whoami" {
		t.Fatalf("a call a person approved: %v (ran %q)", err, fake.gotCmd)
	}
}

func TestTheDoorHonoursACredentialScopedGrant(t *testing.T) {
	ctx := context.Background()
	fake := &fakeWinRM{result: winrm.Result{Stdout: "ok"}}
	srv, _, door := newDoorServer(t, api.Options{WinRM: fake})
	seedWinRMTarget(t, srv, "win-01", "admin-pw") // first credential: svc
	tid := targetID(t, srv, "win-01")
	code, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "deploy", "secret": "deploy-pw"})
	if code != http.StatusCreated {
		t.Fatalf("second credential: %d %s", code, d)
	}
	deployID := int64(jsonMap(t, d)["id"].(float64))
	grantTo(t, srv, tid, "bot", &deployID)
	if _, _, err := door.Exec(ctx, "winrm_exec", "bot", "", map[string]any{"target": "win-01", "command": "whoami"}); err != nil {
		t.Fatalf("the agent is granted `deploy` and must be able to run as it: %v", err)
	}
	if fake.gotUser != "deploy" || fake.gotPass != "deploy-pw" {
		t.Fatalf("ran as %q: a grant scoped to `deploy` must never log in as another credential", fake.gotUser)
	}
}
