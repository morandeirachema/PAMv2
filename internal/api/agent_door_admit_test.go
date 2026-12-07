package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
)

// TestTheDoorAdmitsByTheServersGates (PAMv2's Phase 5): Admit, which the
// agent broker's tools ask before they open a credential on a target this
// server holds, answers by the server's gates: only a grant naming the agent
// reaches, a credential-scoped grant admits its credential alone, and a
// target that requires a typed reason admits an agent only on a call a person
// approved.
func TestTheDoorAdmitsByTheServersGates(t *testing.T) {
	ctx := context.Background()
	srv, _, door := newDoorServer(t, api.Options{})
	seedWinRMTarget(t, srv, "win-adm", "svc-pw") // its first credential: svc
	tid := targetID(t, srv, "win-adm")
	code, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "deploy", "secret": "deploy-pw"})
	if code != http.StatusCreated {
		t.Fatalf("second credential: %d %s", code, d)
	}
	deployID := int64(jsonMap(t, d)["id"].(float64))

	if _, err := door.Admit(ctx, "bot", "win-adm", ""); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("an agent no grant names: %v", err)
	}
	if _, err := door.Admit(ctx, "bot", "no-such-target", ""); err == nil {
		t.Fatal("a target that does not exist was admitted")
	}
	grantTo(t, srv, tid, "bot", &deployID)
	adm, err := door.Admit(ctx, "bot", "win-adm", "")
	if err != nil || adm.Target.Name != "win-adm" || len(adm.Credentials) != 1 || adm.Credentials[0].Username != "deploy" {
		t.Fatalf("a grant scoped to `deploy` admits it alone: %+v %v", adm, err)
	}
	if adm.Credentials[0].SecretEnc == "" {
		t.Fatal("the admitted credential carries no sealed secret to open")
	}
	if _, err := door.Admit(ctx, "other-bot", "win-adm", ""); err == nil {
		t.Fatal("another agent was admitted by bot's grant")
	}

	// A target that requires a typed reason: an agent cannot type one, and
	// only a person's approval of the call stands in for it.
	if code, d := do(t, srv, http.MethodPut, "/api/targets/"+itoa(tid), testAPIKey, map[string]any{
		"name": "win-adm", "host": "127.0.0.1", "port": 5986, "os_type": "windows", "protocol": "winrm", "require_reason": true,
	}); code != http.StatusOK {
		t.Fatalf("require a reason: %d %s", code, d)
	}
	if _, err := door.Admit(ctx, "bot", "win-adm", ""); err == nil || !strings.Contains(err.Error(), "justification") {
		t.Fatalf("an unapproved call to a target that requires a reason: %v", err)
	}
	if adm, err := door.Admit(ctx, "bot", "win-adm", "dana"); err != nil || len(adm.Credentials) != 1 {
		t.Fatalf("a call a person approved: %+v %v", adm, err)
	}
}
