package api_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/winrm"
)

// TestAnAgentsWindowsCommandIsReadAsWindowsReadsIt: at the server's door, an
// agent's Windows command that says one thing and runs another is refused,
// deny list or none, and the deny list is matched whatever its capitals; each
// refusal is on record with why, raises an alert, and opens no credential. A
// person's command is held to the deny list as the operator wrote it, as
// before, and is no alert.
func TestAnAgentsWindowsCommandIsReadAsWindowsReadsIt(t *testing.T) {
	ctx := context.Background()
	for _, denies := range []bool{true, false} {
		fake := &fakeWinRM{result: winrm.Result{Stdout: "ok"}}
		alerts := alert.NewRecorder()
		opts := api.Options{WinRM: fake, Alerter: alerts}
		if denies {
			opts.CommandGuard = denyGuard(t, `shutdown`)
		}
		srv, st, door := newDoorServer(t, opts)
		seedWinRMTarget(t, srv, "win-01", "vaulted-pw")
		tid := targetID(t, srv, "win-01")
		grantTo(t, srv, tid, "bot", nil)
		run := func(command string) error {
			fake.gotCmd = ""
			_, _, err := door.Exec(ctx, "winrm_exec", "bot", "", map[string]any{"target": "win-01", "command": command})
			select {
			case ev := <-alerts.Events:
				if err == nil || ev.Type != "command.blocked" || ev.Actor != "bot" || !strings.HasPrefix(ev.Detail, "agent bot on win-01: ") || strings.ContainsAny(ev.Detail, "\r\n") {
					t.Errorf("deny list %v, %q: %v, alerted as %+v", denies, command, err, ev)
				}
			default:
				if err != nil {
					t.Errorf("deny list %v, %q: refused and no alert", denies, command)
				}
			}
			if (err == nil) != (fake.gotCmd == command) {
				t.Errorf("deny list %v, %q: %v, and the host ran %q", denies, command, err, fake.gotCmd)
			}
			return err
		}

		// What makes the command that runs differ from the one written.
		for command, construct := range map[string]string{
			`sh^utdown /r`:               `cmd escape (^)`,
			`%COMSPEC:~-7,1%hutdown`:     `variable substring or substitution (%VAR:...%)`,
			`cmd /v:on /c echo !x!`:      `delayed expansion (cmd /v)`,
			`powershell -enc AAAA`:       `PowerShell encoded command`,
			"powershell Stop`-Computer":  "PowerShell escape (`)",
			"whoami\r\nshutdown /r /t 0": `control character`,
		} {
			err := run(command)
			if err == nil || !strings.Contains(err.Error(), "command blocked") || !strings.Contains(err.Error(), construct+" makes what runs differ from what is written") {
				t.Errorf("deny list %v, %q: %v", denies, command, err)
			}
			if !blockedAudit(t, st, "win-01", "builtin:"+construct) {
				t.Errorf("deny list %v, %q: no command.blocked row names builtin:%s", denies, command, construct)
			}
		}
		// The deny list, whatever the capitals.
		for _, command := range []string{"shutdown /r", "SHUTDOWN /r", "ShutDown /r"} {
			if err := run(command); (err != nil) != denies {
				t.Errorf("deny list %v, %q: %v", denies, command, err)
			}
		}
		if denies && !blockedAudit(t, st, "win-01", "shutdown") {
			t.Error("no command.blocked row names the pattern")
		}
		opened := 3 // the three above, with no deny list
		if denies {
			opened = 0
		}
		if got := len(auditRows(t, st, "credential.use")); got != opened {
			t.Errorf("deny list %v: %d credentials opened, want %d", denies, got, opened)
		}
		// Ordinary commands pass, a caret between quotes among them.
		for _, command := range []string{"whoami", `findstr "^ERROR" app.log`} {
			if err := run(command); err != nil {
				t.Errorf("deny list %v, %q: %v", denies, command, err)
			}
		}

		// A person's, over REST: the deny list as it is written.
		person := func(command string) int {
			fake.gotCmd = ""
			code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/winrm", tid), testAPIKey, map[string]any{"command": command})
			return code
		}
		if code := person(`echo a ^& b`); code != http.StatusOK || fake.gotCmd != `echo a ^& b` {
			t.Errorf("deny list %v: a person's caret: %d, the host ran %q", denies, code, fake.gotCmd)
		}
		if code := person("shutdown /r"); (code == http.StatusOK) == denies {
			t.Errorf("deny list %v: a person's denied command: %d", denies, code)
		}
		if len(alerts.Events) != 0 {
			t.Errorf("deny list %v: a person's command alerted: %+v", denies, <-alerts.Events)
		}
	}
}

// TestAnAgentsRefusedSSHCommandIsAnAlert: the deny list's refusal of an
// agent's ssh_exec, which only its row in the trail told of.
func TestAnAgentsRefusedSSHCommandIsAnAlert(t *testing.T) {
	alerts := alert.NewRecorder()
	srv, _, door := newDoorServer(t, api.Options{CommandGuard: denyGuard(t, `rm\s+-rf`), Alerter: alerts})
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "lin-01", "host": "192.0.2.1", "port": 22, "os_type": "linux", "protocol": "ssh",
	})
	grantTo(t, srv, int64(jsonMap(t, td)["id"].(float64)), "bot", nil)
	if _, _, err := door.Exec(context.Background(), "ssh_exec", "bot", "", map[string]any{"target": "lin-01", "command": "rm -rf /"}); err == nil {
		t.Fatal("a denied command ran")
	}
	select {
	case ev := <-alerts.Events:
		if ev.Type != "command.blocked" || ev.Actor != "bot" || ev.Detail != "agent bot on lin-01: \"rm -rf /\"" {
			t.Fatalf("the alert: %+v", ev)
		}
	default:
		t.Fatal("no alert")
	}
}
