package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/cmdguard"
	"github.com/morandeirachema/pamv2/agentbroker/internal/winrmexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/winrmexec/winrmtest"
)

const winrmPassword = "Vaulted-Win-Pa55!"

const winrmPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: win-changes-need-a-human
    tool: winrm_exec
    agents: [bot]
    when: { args.command: { in: ["net stop spooler"] } }
    effect: require_approval
    approvers: [ops]
  - id: win-commands
    tool: winrm_exec
    agents: [bot]
    effect: allow
`

// TestWinRMExec proves Phase 41 end to end: a command runs on a Windows host
// (the in-process WS-Man stub) only with the vaulted password, over HTTPS to
// the registered endpoint; the guard refuses Windows evasions and deny-list
// matches in any case before any credential is opened and before the host
// hears anything; the shell is deleted after success, failure and timeout; a
// parked command runs once after approval; the password appears in no
// response, trail row, chain row or result.
func TestWinRMExec(t *testing.T) {
	srv := winrmtest.New(t, "pamsvc", winrmPassword)
	srv.SetScript("hostname", winrmtest.Script{Stdout: "WIN-01\r\n"})
	srv.SetScript("sc query spooler & exit /b 3", winrmtest.Script{Stdout: "STATE : 4 RUNNING\r\n", Stderr: "exit 3\r\n", ExitCode: 3})
	srv.SetScript("type C:\\ops\\notes.txt", winrmtest.Script{Stdout: "svc password is " + winrmPassword + "\r\n"})
	srv.SetScript("net stop spooler", winrmtest.Script{Stdout: "The Print Spooler service was stopped successfully.\r\n"})
	srv.SetScript(`findstr /c:"^ERROR" C:\logs\app.log`, winrmtest.Script{Stdout: "ERROR one\r\n", Chunks: 2})
	guard, err := cmdguard.Parse(strings.NewReader("\\bshutdown\\b\n\\bformat\\s+[a-z]:\n"))
	if err != nil {
		t.Fatal(err)
	}
	h := newMCPHarnessWith(t, winrmPolicy, func(o *api.Options) {
		o.Guard = guard
		o.WinRM = winrmexec.Config{Timeout: 5 * time.Second}
	})
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	ca := string(srv.CA())

	// Administration: https only, a clean path, a CA that is one; the
	// endpoint defaults its path to /wsman.
	for _, bad := range []map[string]any{
		{"name": "win-01", "kind": "winrm", "url": "http://" + srv.Listener.Addr().String() + "/wsman", "ca": ca},
		{"name": "win-01", "kind": "winrm", "url": "https://u:p@" + srv.Listener.Addr().String() + "/wsman", "ca": ca},
		{"name": "win-01", "kind": "winrm", "url": srv.URL + "/a/../wsman", "ca": ca},
		{"name": "win-01", "kind": "winrm", "url": srv.URL + "/wsman?x=1", "ca": ca},
		{"name": "win-01", "kind": "winrm", "url": srv.URL, "ca": "not a certificate"},
		{"name": "win-01", "kind": "winrm", "url": srv.URL, "allow": []string{"GET /**"}},
	} {
		h.want(h.do("POST", "/api/targets", adminKey, bad, nil), 400)
	}
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "win-01", "kind": "winrm", "url": srv.URL, "ca": ca}, &tgt), 201)
	id := int(tgt["id"].(float64))
	if tgt["url"] != srv.URL+"/wsman" || tgt["ca"] != ca {
		t.Fatalf("created: %v", tgt)
	}
	creds := fmt.Sprintf("/api/targets/%d/credentials", id)
	for _, bad := range []map[string]any{
		{"kind": "ssh_key", "username": "pamsvc", "secret": "-----BEGIN OPENSSH PRIVATE KEY-----"},
		{"kind": "bearer", "secret": "x"},
		{"secret": winrmPassword},
		{"username": "pam:svc", "secret": winrmPassword},
		{"username": "pam\nsvc", "secret": winrmPassword},
	} {
		h.want(h.do("POST", creds, adminKey, bad, nil), 400)
	}
	var cred map[string]any
	h.want(h.do("POST", creds, adminKey, map[string]any{"username": "pamsvc", "secret": winrmPassword}, &cred), 201) // password by default
	if cred["kind"] != "password" || strings.Contains(fmt.Sprint(cred), winrmPassword) {
		t.Fatalf("credential: %v", cred)
	}
	grants := fmt.Sprintf("/api/targets/%d/grants", id)
	h.want(h.do("POST", grants, adminKey, map[string]any{"agent": "bot", "namespaces": []string{"x"}}, nil), 400)
	h.want(h.do("POST", grants, adminKey, map[string]any{"agent": "bot"}, nil), 201)
	// A WinRM password is not rotatable on the target (Phase 36 covers ssh and postgres).
	h.want(h.do("POST", fmt.Sprintf("/api/credentials/%d/rotate", int(cred["id"].(float64))), adminKey, nil, nil), 409)

	sid := h.initialize(h.botKey)
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": tool, "arguments": args})
		return callResult(t, out)
	}
	run := func(command string) map[string]any {
		t.Helper()
		return call("winrm_exec", map[string]any{"target": "win-01", "command": command})
	}
	result := func(res map[string]any) map[string]any {
		t.Helper()
		if res["status"] != "executed" {
			t.Fatalf("not executed: %v", res)
		}
		return res["result"].(map[string]any)
	}

	// The agent sees the endpoint.
	targets := result(call("list_targets", map[string]any{}))["targets"].([]any)
	found := false
	for _, x := range targets {
		if m := x.(map[string]any); m["name"] == "win-01" {
			found = m["kind"] == "winrm" && m["url"] == srv.URL+"/wsman"
		}
	}
	if !found {
		t.Fatalf("list_targets: %v", targets)
	}

	// A command runs with the vaulted password and comes back whole.
	r := result(run("hostname"))
	if r["stdout"] != "WIN-01\r\n" || r["stderr"] != "" || r["exit_code"].(float64) != 0 || r["truncated"] != false || r["username"] != "pamsvc" {
		t.Fatalf("hostname: %v", r)
	}
	reqs := srv.Requests()
	if len(reqs) != 5 || reqs[1].Command != "hostname" {
		t.Fatalf("host saw %+v", reqs)
	}
	for _, q := range reqs {
		if q.User != "pamsvc" {
			t.Fatalf("request as %q", q.User)
		}
	}
	// A non-zero exit and an unknown command are results, not errors; a quoted
	// caret is cmd's ordinary character and passes; chained commands pass the
	// guard when nothing in them is denied.
	if r = result(run("sc query spooler & exit /b 3")); r["exit_code"].(float64) != 3 || r["stderr"] != "exit 3\r\n" {
		t.Fatalf("exit 3: %v", r)
	}
	if r = result(run("frobnicate.exe")); r["exit_code"].(float64) != 1 || !strings.Contains(r["stderr"].(string), "is not recognized") {
		t.Fatalf("unknown: %v", r)
	}
	if r = result(run(`findstr /c:"^ERROR" C:\logs\app.log`)); r["stdout"] != "ERROR one\r\n" {
		t.Fatalf("quoted caret: %v", r)
	}
	// A host that prints the password cannot hand it to the agent.
	if res := run("type C:\\ops\\notes.txt"); res["status"] != "executed" || strings.Contains(res["text"].(string), winrmPassword) || !strings.Contains(res["text"].(string), "[REDACTED:credential]") {
		t.Fatalf("echoed password: %v", res["text"])
	}
	if srv.OpenShells() != 0 {
		t.Fatalf("%d shells left open", srv.OpenShells())
	}

	// The guard: Windows evasions and deny-list matches in any case are
	// refused before any credential is opened; the host hears nothing.
	before := len(srv.Requests())
	for cmd, want := range map[string]string{
		"sh^utdown /r /t 0":                                    "cmd escape",
		"%COMSPEC:~-7,1%hutdown /r":                            "variable substring",
		`cmd /v:on /c "set x=shut&& call !x!down"`:             "delayed expansion",
		"powershell -enc UwB0AG8AcAAtAEMAbwBtAHAAdQB0AGUAcgA=": "encoded command",
		"powershell -Command Stop-`Computer":                   "PowerShell escape",
		"hostname\r\nshutdown /r":                              "control character",
		"SHUTDOWN /r /t 0":                                     "deny list",
		"ShutDown.exe /s":                                      "deny list",
		"hostname & FORMAT D: /q":                              "deny list",
	} {
		res := run(cmd)
		if res["status"] != "failed" || !strings.Contains(res["reason"].(string), want) {
			t.Fatalf("%q: %v", cmd, res)
		}
	}
	if n := len(srv.Requests()); n != before {
		t.Fatalf("a blocked command reached the host: %+v", srv.Requests()[before:])
	}

	// A change parks for a human and runs once, after an approver (not the
	// owner) approves.
	var bob struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"ops"}}, &bob), 201)
	res := run("net stop spooler")
	if res["status"] != "pending_approval" || len(srv.Requests()) != before {
		t.Fatalf("park: %v", res)
	}
	h.want(h.do("POST", "/api/approvals/"+res["call_id"].(string)+"/approve", bob.Token, nil, nil), 200)
	_, out := h.rpc(h.botKey, sid, "", "broker/resume", map[string]any{"token": res["resume_token"]})
	if r = result(callResult(t, out)); !strings.Contains(r["stdout"].(string), "stopped successfully") {
		t.Fatalf("approved: %v", r)
	}
	ran := 0
	for _, c := range srv.Commands() {
		if c == "net stop spooler" {
			ran++
		}
	}
	if ran != 1 {
		t.Fatalf("the approved command ran %d times", ran)
	}

	// The host no longer takes the vaulted password: refused, nothing ran, the
	// error names neither password.
	srv.SetPassword("changed-on-the-host")
	before = len(srv.Commands())
	res = run("hostname")
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "401") || strings.Contains(res["reason"].(string), winrmPassword) || len(srv.Commands()) != before {
		t.Fatalf("wrong password: %v", res)
	}
	srv.SetPassword(winrmPassword)

	// A host that hangs: the call ends at the timeout and the shell is deleted.
	srv.Misbehave(winrmtest.HangReceive)
	h2 := newMCPHarnessWith(t, winrmPolicy, func(o *api.Options) { o.WinRM = winrmexec.Config{Timeout: time.Second} })
	var t2 map[string]any
	h2.want(h2.do("POST", "/api/targets", adminKey, map[string]any{"name": "win-01", "kind": "winrm", "url": srv.Endpoint(), "ca": ca}, &t2), 201)
	h2.want(h2.do("POST", fmt.Sprintf("/api/targets/%d/credentials", int(t2["id"].(float64))), adminKey, map[string]any{"username": "pamsvc", "secret": winrmPassword}, nil), 201)
	h2.want(h2.do("POST", fmt.Sprintf("/api/targets/%d/grants", int(t2["id"].(float64))), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	sid2 := h2.initialize(h2.botKey)
	start := time.Now()
	res = callResult(t, mustRPC(h2, h2.botKey, sid2, "tools/call", map[string]any{"name": "winrm_exec", "arguments": map[string]any{"target": "win-01", "command": "hostname"}}))
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "deadline") || time.Since(start) > 15*time.Second {
		t.Fatalf("hung host: %v after %v", res, time.Since(start))
	}
	if srv.OpenShells() != 0 {
		t.Fatalf("the timed-out call left %d shells open", srv.OpenShells())
	}
	srv.Misbehave(winrmtest.Normal)

	// Not a winrm target: refused.
	if res := call("winrm_exec", map[string]any{"target": "web-01", "command": "hostname"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "not a winrm target") {
		t.Fatalf("ssh target: %v", res)
	}

	// The record: command.blocked under the agent for each refusal, the
	// built-in ones named as such; the password in no trail or chain row.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit?limit=5000", adminKey, nil, &evs), 200)
	blocked, builtin, created := 0, 0, false
	for _, e := range evs {
		d := e["detail"].(string)
		if e["action"] == "command.blocked" && e["actor"] == "bot" && strings.Contains(d, "tool:winrm_exec") {
			blocked++
			if strings.Contains(d, `pattern:"builtin:`) {
				builtin++
			}
		}
		created = created || (e["action"] == "target.create" && strings.Contains(d, "kind:winrm") && strings.Contains(d, "ca:sha256:"))
		if strings.Contains(d, winrmPassword) {
			t.Fatalf("password in audit: %s", d)
		}
	}
	if blocked != 9 || builtin != 6 || !created {
		t.Fatalf("trail: %d blocked, %d built-in, created %v", blocked, builtin, created)
	}
	for _, ev := range mustChain(t, h) {
		if strings.Contains(ev.Detail, winrmPassword) {
			t.Fatal("password in chain")
		}
	}
}
