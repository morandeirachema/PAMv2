package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
	"github.com/morandeirachema/pamv2/internal/winrm"
)

// TestTheAgentDoorKeepsTheServersGates (PAMv2's Phase 5, step 3): the door
// the agent broker uses onto this server's inventory reaches a target only
// through a grant that names the agent or its role, even where this server
// lets anyone reach a target with no grant; runs this server's own agent tool
// with its gates, the vaulted secret injected and never returned; holds an
// access request to a person's approval of the call; and asks again before
// it runs, so nothing an agent is not granted runs.
func TestTheAgentDoorKeepsTheServersGates(t *testing.T) {
	ctx := context.Background()
	fake := &fakeWinRM{result: winrm.Result{Stdout: "contoso\\svc\r\n"}}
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
	handler, err := api.New(st, v, resolver, nil, api.Options{WinRM: fake})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	door := handler.AgentDoor()

	seedWinRMTarget(t, srv, "win-door", "vaulted-pw")
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "win-gated", "host": "10.0.0.10", "port": 5985, "os_type": "windows", "protocol": "winrm", "require_approval": true,
	})
	gated := int64(jsonMap(t, td)["id"].(float64))
	if code, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": gated, "username": "svc", "secret": "gated-pw"}); code != http.StatusCreated {
		t.Fatalf("seed credential: %d %s", code, d)
	}
	exec := func(target, approvedBy string) (map[string]any, error) {
		data, _, err := door.Exec(ctx, "winrm_exec", "bot", approvedBy, map[string]any{"target": target, "command": "whoami"})
		return data, err
	}

	// No grant at all: open to anyone this server lets connect, but not to an
	// agent through this door.
	if ok, err := door.Reaches(ctx, "bot", "win-door"); err != nil || ok {
		t.Fatalf("a target with no grant reached: %v %v", ok, err)
	}
	if _, err := exec("win-door", ""); err == nil || fake.gotCmd != "" {
		t.Fatalf("a tool ran on a target with no grant: %v (ran %q)", err, fake.gotCmd)
	}
	if ok, err := door.Reaches(ctx, "bot", "no-such-target"); err != nil || ok {
		t.Fatalf("a target that does not exist: %v %v", ok, err)
	}

	// A grant to the agent's name reaches; another agent's does not.
	tid := targetID(t, srv, "win-door")
	if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", tid), testAPIKey, map[string]any{"subject_type": "agent", "subject": "bot"}); code != http.StatusCreated {
		t.Fatalf("grant: %d %s", code, d)
	}
	if ok, err := door.Reaches(ctx, "bot", "win-door"); err != nil || !ok {
		t.Fatalf("a granted target: %v %v", ok, err)
	}
	// The ids the agent broker's tools may open, and list.
	if ids, err := door.AdmitIDs(ctx, "bot", "win-door", ""); err != nil || len(ids) != 1 {
		t.Fatalf("the credentials admitted for the agent: %v %v", ids, err)
	}
	if ids, err := door.UsableIDs(ctx, "bot", "win-door"); err != nil || len(ids) != 1 {
		t.Fatalf("the credentials the agent's grants cover: %v %v", ids, err)
	}
	if ids, err := door.UsableIDs(ctx, "other-bot", "win-door"); err != nil || len(ids) != 0 {
		t.Fatalf("the credentials another agent's grants cover: %v %v", ids, err)
	}
	if ok, err := door.Reaches(ctx, "other-bot", "win-door"); err != nil || ok {
		t.Fatalf("another agent's grant: %v %v", ok, err)
	}
	data, err := exec("win-door", "")
	if err != nil {
		t.Fatalf("the granted call: %v", err)
	}
	if fake.gotPass != "vaulted-pw" || !strings.Contains(fmt.Sprint(data), "contoso") || strings.Contains(fmt.Sprint(data), "vaulted-pw") {
		t.Fatalf("the vaulted secret was not injected, or came back: pass %q, data %v", fake.gotPass, data)
	}

	// A person's stop of the target for agents holds at the door itself
	// (PAMv2's Phase 10, finding DK): the agent broker read it before it
	// asked, and a stop placed since is not passed.
	if err := st.DisableTarget(ctx, tid, time.Now(), "alice", "incident 7"); err != nil {
		t.Fatal(err)
	}
	fake.gotCmd = ""
	if _, err := exec("win-door", ""); err == nil || fake.gotCmd != "" {
		t.Fatalf("a tool ran on a stopped target: %v (ran %q)", err, fake.gotCmd)
	}
	// And for every other tool, which asks AdmitIDs before it opens a
	// credential (audit of 2026-12-10: only Exec read the stop).
	if ids, err := door.AdmitIDs(ctx, "bot", "win-door", ""); err == nil {
		t.Fatalf("a stopped target admitted credentials %v", ids)
	}
	if err := st.EnableTarget(ctx, tid); err != nil {
		t.Fatal(err)
	}

	// A target behind an access request: refused unless a person approved
	// this very call.
	if code, d := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", gated), testAPIKey, map[string]any{"subject_type": "role", "subject": "agent"}); code != http.StatusCreated {
		t.Fatalf("grant to the agent role: %d %s", code, d)
	}
	if _, err := exec("win-gated", ""); err == nil || !strings.Contains(err.Error(), "requires an approved access request") {
		t.Fatalf("an unapproved call to a gated target: %v", err)
	}
	if _, err := exec("win-gated", "dana"); err != nil || fake.gotPass != "gated-pw" {
		t.Fatalf("a call a person approved: %v (pass %q)", err, fake.gotPass)
	}

	if _, _, err := door.Exec(ctx, "reveal_credential", "bot", "", map[string]any{"target": "win-door"}); err == nil {
		t.Fatal("the door runs only its two tools")
	}
}

// targetID is the id of the target named name.
func targetID(t *testing.T, srv *httptest.Server, name string) int64 {
	t.Helper()
	_, d := do(t, srv, http.MethodGet, "/api/targets", testAPIKey, nil)
	for _, tg := range jsonArray(t, d) {
		if tg["name"] == name {
			return int64(tg["id"].(float64))
		}
	}
	t.Fatalf("no target %s", name)
	return 0
}

// seedWinRMTarget adds a WinRM target with one password credential.
// whose secret is distinct from the name, so a leak check is meaningful.
func seedWinRMTarget(t *testing.T, srv *httptest.Server, name, secret string) {
	t.Helper()
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": name, "host": "10.0.0.9", "port": 5985, "os_type": "windows", "protocol": "winrm",
	})
	tid := int64(jsonMap(t, td)["id"].(float64))
	if st, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{
		"target_id": tid, "username": "svc", "secret": secret,
	}); st != http.StatusCreated {
		t.Fatalf("seed credential: %d %s", st, d)
	}
}
