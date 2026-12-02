package api_test

// doublelock_machines_test.go is Phase 308's regression for DoubleLock on the
// two paths that hand a plaintext secret to a machine. DoubleLock (Phase 135)
// promises that an administrator ALONE cannot read the secret: reveal and
// checkout ask for a second password the administrator does not hold. But an
// administrator can also mint an agent key or an application, grant it the
// credential, and ask for the secret as that identity — and neither path
// asked. Neither can: a program has no second password to type. So a
// DoubleLocked secret is not delivered to either, as a door that cannot ask
// for a justification refuses (Phase 301). Server-side use — the proxies'
// injection, an agent's ssh_exec — is unchanged: the secret never leaves.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv1/internal/winrm"
)

const dlPassword = "a-long-second-password-for-two"

func TestADoubleLockedSecretIsNotDeliveredToAMachine(t *testing.T) {
	fake := &fakeWinRM{result: winrm.Result{Stdout: "ok\r\n"}}
	opts := brokerOpts(t, fake, brokerVendorRules)
	opts.AppSecretsEnabled = true
	srv, st := newTestServerOpts(t, nil, opts)
	seedWinRMTarget(t, srv, "win-dl", "vaulted-pw")
	creds, err := st.ListCredentials(context.Background(), 0, 0, 0)
	if err != nil || len(creds) != 1 {
		t.Fatalf("seed creds: %v %d", err, len(creds))
	}
	credID := creds[0].ID
	if code, data := do(t, srv, http.MethodPost, fmt.Sprintf("/api/credentials/%d/doublelock", credID), testAPIKey,
		map[string]any{"holder": "carol", "password": dlPassword}); code != http.StatusNoContent {
		t.Fatalf("set DoubleLock: %d %s", code, data)
	}

	// An agent.
	_, ad := do(t, srv, http.MethodPost, "/v1/agents", testAPIKey, map[string]any{"name": "dl-bot", "owner": "alice"})
	tok, _ := jsonMap(t, ad)["token"].(string)
	if tok == "" {
		t.Fatalf("no agent token: %s", ad)
	}
	_, rd := doBearer(t, srv, http.MethodPost, "/v1/tool-calls", tok, map[string]any{
		"tool": "reveal_credential", "args": map[string]any{"credential_id": credID},
	})
	if m := jsonMap(t, rd); m["status"] == "executed" || strings.Contains(string(rd), "vaulted-pw") {
		t.Fatalf("an agent was given a DoubleLocked secret: %s", rd)
	}
	// Server-side use is not delivery: the agent can still run a command.
	_, rd = doBearer(t, srv, http.MethodPost, "/v1/tool-calls", tok, map[string]any{
		"tool": "winrm_exec", "args": map[string]any{"target": "win-dl", "command": "whoami"},
	})
	if m := jsonMap(t, rd); m["status"] != "executed" || fake.gotPass != "vaulted-pw" {
		t.Fatalf("server-side use of a DoubleLocked credential: %s", rd)
	}

	// An application.
	_, data := do(t, srv, http.MethodPost, "/v1/apps", testAPIKey, map[string]any{"name": "dl-app", "owner": "team"})
	app := jsonMap(t, data)
	appID, appTok := int64(app["id"].(float64)), app["token"].(string)
	if s, b := do(t, srv, http.MethodPost, fmt.Sprintf("/v1/apps/%d/grants", appID), testAPIKey, map[string]any{"credential_id": credID}); s != http.StatusCreated {
		t.Fatalf("grant: %d %s", s, b)
	}
	s, b := appGet(t, srv, fmt.Sprintf("/v1/app-secrets/%d", credID), appTok)
	if s != http.StatusForbidden || strings.Contains(string(b), "vaulted-pw") {
		t.Fatalf("an application fetching a DoubleLocked secret: status %d body %s, want 403", s, b)
	}

	// Both refusals are on the trail, and nothing was revealed.
	if n := len(auditRows(t, st, "credential.reveal")); n != 0 {
		t.Fatalf("a refused delivery was audited as a reveal: %d rows", n)
	}
	denied := auditRows(t, st, "credential.doublelock_denied")
	var agent, application bool
	for _, e := range denied {
		agent = agent || strings.Contains(e.Detail, "op:agent-reveal")
		application = application || strings.Contains(e.Detail, "op:app-secret")
	}
	if !agent || !application {
		t.Fatalf("want a credential.doublelock_denied row for each path, got %+v", denied)
	}

	// With DoubleLock removed (which takes the password), both are delivered.
	if code, data := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/credentials/%d/doublelock", credID), testAPIKey,
		map[string]any{"password": dlPassword}); code != http.StatusNoContent {
		t.Fatalf("clear DoubleLock: %d %s", code, data)
	}
	if s, b := appGet(t, srv, fmt.Sprintf("/v1/app-secrets/%d", credID), appTok); s != http.StatusOK {
		t.Fatalf("an application after DoubleLock is removed: %d %s", s, b)
	}
	_, rd = doBearer(t, srv, http.MethodPost, "/v1/tool-calls", tok, map[string]any{
		"tool": "reveal_credential", "args": map[string]any{"credential_id": credID},
	})
	if m := jsonMap(t, rd); m["status"] != "executed" {
		t.Fatalf("an agent after DoubleLock is removed: %s", rd)
	}
}
