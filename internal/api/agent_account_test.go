package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/winrm"
)

// addCredential vaults one more account on the target and answers its id.
func addCredential(t *testing.T, srv *httptest.Server, targetID int64, body map[string]any) int64 {
	t.Helper()
	body["target_id"] = targetID
	code, d := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, body)
	if code != http.StatusCreated {
		t.Fatalf("seed credential: %d %s", code, d)
	}
	return int64(jsonMap(t, d)["id"].(float64))
}

// TestAnAgentsCommandRunsAsTheAccountItNames: the account a command runs as
// is what policy decided on and what a person approved, so winrm_exec and
// ssh_exec run as the account the call names or not at all, and a call that
// names none on a target with several is refused, not guessed. Until then
// both ran as the target's first account whatever the call named: a rule on
// args.username, or an approver, agreed to one account and the command ran as
// another.
func TestAnAgentsCommandRunsAsTheAccountItNames(t *testing.T) {
	ctx := context.Background()
	fake := &fakeWinRM{result: winrm.Result{Stdout: "ok"}}
	srv, st, door := newDoorServer(t, api.Options{WinRM: fake})
	seedWinRMTarget(t, srv, "win-01", "svc-pw") // its first account: svc
	tid := targetID(t, srv, "win-01")
	low := addCredential(t, srv, tid, map[string]any{"username": "lowpriv", "secret": "low-pw"})
	addCredential(t, srv, tid, map[string]any{"username": "backup", "secret": "backup-pw"})
	grantTo(t, srv, tid, "bot", nil)
	grantTo(t, srv, tid, "low-bot", &low)
	// run answers the account the host saw, "" when nothing reached it.
	run := func(agent string, username any) (string, map[string]any, error) {
		fake.gotUser, fake.gotPass, fake.gotCmd = "", "", ""
		args := map[string]any{"target": "win-01", "command": "whoami"}
		if username != nil {
			args["username"] = username
		}
		data, _, err := door.Exec(ctx, "winrm_exec", agent, "", args)
		return fake.gotUser + ":" + fake.gotPass, data, err
	}
	for account, pass := range map[string]string{"svc": "svc-pw", "lowpriv": "low-pw", "backup": "backup-pw"} {
		if ran, data, err := run("bot", account); err != nil || ran != account+":"+pass || data["username"] != account {
			t.Errorf("named %s: ran as %q, said %v, %v", account, ran, data["username"], err)
		}
	}
	for what, c := range map[string]struct {
		agent    string
		username any
		want     string
	}{
		"an account there is not":                   {"bot", "nobody-here", `no credential for username "nobody-here"`},
		"another spelling of one":                   {"bot", "SVC", `no credential for username "SVC"`},
		"none, and there are several":               {"bot", nil, "name one with the username argument"},
		"an empty one, and there are several":       {"bot", "", "name one with the username argument"},
		"not a name":                                {"bot", 7.0, "username must be a string"},
		"one its grant does not cover":              {"low-bot", "svc", `no credential for username "svc"`},
		"one there is not, and its grant is scoped": {"low-bot", "nobody-here", `no credential for username "nobody-here"`},
	} {
		if ran, _, err := run(c.agent, c.username); err == nil || !strings.Contains(err.Error(), c.want) || ran != ":" {
			t.Errorf("%s: ran as %q, %v; want a refusal saying %q", what, ran, err, c.want)
		}
	}
	// Two credentials of one account are one account; a provisioner, which
	// list_credentials does not name, is none.
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "win-02", "host": "10.0.0.10", "port": 5985, "os_type": "windows", "protocol": "winrm",
	})
	second := int64(jsonMap(t, td)["id"].(float64))
	addCredential(t, srv, second, map[string]any{"username": "maker", "secret": "maker-pw", "provisioner": true})
	addCredential(t, srv, second, map[string]any{"username": "app", "secret": "app-pw"})
	addCredential(t, srv, second, map[string]any{"username": "app", "secret": "app-pw-2"})
	grantTo(t, srv, second, "bot", nil)
	fake.gotUser, fake.gotPass = "", ""
	if _, _, err := door.Exec(ctx, "winrm_exec", "bot", "", map[string]any{"target": "win-02", "command": "whoami"}); err != nil || fake.gotUser+":"+fake.gotPass != "app:app-pw" {
		t.Errorf("one account in two credentials, unnamed: ran as %q:%q, %v", fake.gotUser, fake.gotPass, err)
	}
	fake.gotUser = ""
	if _, _, err := door.Exec(ctx, "winrm_exec", "bot", "", map[string]any{"target": "win-02", "command": "whoami", "username": "maker"}); err == nil || fake.gotUser != "" {
		t.Errorf("the provisioner, named: ran as %q, %v", fake.gotUser, err)
	}
	// One account the agent may use needs no name.
	if ran, data, err := run("low-bot", nil); err != nil || ran != "lowpriv:low-pw" || data["username"] != "lowpriv" {
		t.Errorf("the only account it may use, unnamed: ran as %q, said %v, %v", ran, data["username"], err)
	}
	// What the trail says was opened is what ran, and a refusal opened none.
	opened := map[string]int{}
	for _, e := range auditRows(t, st, "credential.use") {
		for _, f := range strings.Fields(e.Detail) {
			if user, ok := strings.CutPrefix(f, "cred_user:"); ok {
				opened[user]++
			}
		}
	}
	if fmt.Sprint(opened) != "map[app:1 backup:1 lowpriv:2 svc:1]" {
		t.Errorf("the accounts opened, on record: %v", opened)
	}
}

// TestAnAgentsSSHCommandRunsAsTheAccountItNames is the same for ssh_exec, on
// an SSH server that lets one account in alone: a pass is that login.
func TestAnAgentsSSHCommandRunsAsTheAccountItNames(t *testing.T) {
	ctx := context.Background()
	host := startAccountScanSSHServer(t, "deploy", "deploy-pw", "ran\n")
	srv, st, door := newDoorServer(t, api.Options{})
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "lin-01", "host": host.host, "port": host.port, "os_type": "linux", "protocol": "ssh",
	})
	tid := int64(jsonMap(t, td)["id"].(float64))
	grantTo(t, srv, tid, "bot", nil)
	run := func(username string) (map[string]any, error) {
		args := map[string]any{"target": "lin-01", "command": "id"}
		if username != "" {
			args["username"] = username
		}
		data, _, err := door.Exec(ctx, "ssh_exec", "bot", "", args)
		return data, err
	}

	// A certificate authority is not something ssh_exec logs in with: beside
	// it, the one password is the only account.
	addCredential(t, srv, tid, map[string]any{"username": "root", "secret_type": "ssh_ca"})
	if _, err := run(""); err == nil || !strings.Contains(err.Error(), "zero-standing-privilege") {
		t.Errorf("a target with an authority alone: %v", err)
	}
	addCredential(t, srv, tid, map[string]any{"username": "deploy", "secret": "deploy-pw"})
	if data, err := run(""); err != nil || data["username"] != "deploy" {
		t.Errorf("the only account it logs in with, unnamed: %v %v", data, err)
	}
	if _, err := run("root"); err == nil || !strings.Contains(err.Error(), "zero-standing-privilege") {
		t.Errorf("the authority's account, named: %v", err)
	}

	// Two accounts, and the host's is the second.
	addCredential(t, srv, tid, map[string]any{"username": "admin", "secret": "admin-pw"})
	if data, err := run("deploy"); err != nil || data["username"] != "deploy" || !strings.Contains(fmt.Sprint(data["output"]), "ran") {
		t.Errorf("named deploy: %v %v", data, err)
	}
	if _, err := run(""); err == nil || !strings.Contains(err.Error(), "name one with the username argument") {
		t.Errorf("none named, and there are several: %v", err)
	}
	if _, err := run("ghost"); err == nil || !strings.Contains(err.Error(), `no credential for username "ghost"`) {
		t.Errorf("an account there is not: %v", err)
	}
	for _, e := range auditRows(t, st, "ssh.exec") {
		if !strings.Contains(e.Detail, "user:deploy ") {
			t.Errorf("a command on record as another account: %s", e.Detail)
		}
	}
}
