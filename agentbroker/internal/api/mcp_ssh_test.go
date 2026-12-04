package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/cmdguard"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
)

const sshPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: bot-ssh
    tool: ssh_exec
    agents: [bot]
    when: { args.target: { in: [sshd, locked, twins] } }
    effect: allow
    scope: "ssh:{target}"
`

// TestSSHExecJIT is the proof the whole product rests on: the agent runs a
// command on a host whose sshd accepts ONLY the vaulted password, and the
// agent never possessed it.
func TestSSHExecJIT(t *testing.T) {
	srv := sshtest.Start(t, "root", "vaulted-pw")
	guard, _ := cmdguard.Parse(strings.NewReader(`\brm\s+-rf\b`))
	h := newMCPHarnessWith(t, sshPolicy, func(o *api.Options) {
		o.Guard = guard
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
	})
	mk := func(name, user, secret string) int {
		var tgt map[string]any
		h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": name, "host": srv.Host, "port": srv.Port}, &tgt), 201)
		id := int(tgt["id"].(float64))
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": user, "secret": secret}, nil), 201)
		return id
	}
	sshd := mk("sshd", "root", "vaulted-pw")
	locked := mk("locked", "root", "wrong-pw")
	twins := mk("twins", "root", "vaulted-pw")
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", twins), adminKey, map[string]any{"username": "deploy", "secret": "other"}, nil), 201)
	for _, id := range []int{sshd, locked, twins} {
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	}
	// db-01 (created by the harness) is NOT granted to bot.

	sid := h.initialize(h.botKey)
	call := func(key, session string, args map[string]any) map[string]any {
		_, out := h.rpc(key, session, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": args})
		return callResult(t, out)
	}

	// ssh_exec is listed for bot now that a rule could allow it.
	_, out := h.rpc(h.botKey, sid, "", "tools/list", nil)
	if names := ruledTools(t, out); strings.Join(names, ",") != "list_targets,ssh_exec" {
		t.Fatalf("tools: %v", names)
	}

	// The happy path: output comes back, the credential does not.
	res := call(h.botKey, sid, map[string]any{"target": "sshd", "command": "uptime"})
	if res["status"] != "executed" || res["scope"] != "ssh:sshd" {
		t.Fatalf("%v", res)
	}
	r := res["result"].(map[string]any)
	if r["output"] != "ran: uptime\n" || r["exit_code"].(float64) != 0 || r["username"] != "root" {
		t.Fatalf("%v", r)
	}
	if strings.Contains(res["text"].(string), "vaulted-pw") {
		t.Fatal("credential leaked into the result")
	}
	// Non-zero exit is a result.
	if res := call(h.botKey, sid, map[string]any{"target": "sshd", "command": "exit 3"}); res["status"] != "executed" || res["result"].(map[string]any)["exit_code"].(float64) != 3 {
		t.Fatalf("%v", res)
	}
	// Command guard: refused before any dial, audited.
	res = call(h.botKey, sid, map[string]any{"target": "sshd", "command": "rm -rf /tmp/x"})
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "blocked") {
		t.Fatalf("%v", res)
	}
	// A reloaded deny list takes effect on the next call (G27).
	wider, _ := cmdguard.Parse(strings.NewReader("\\brm\\s+-rf\\b\n\\buptime\\b"))
	h.server.SetGuard(wider)
	if res := call(h.botKey, sid, map[string]any{"target": "sshd", "command": "uptime"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "blocked") {
		t.Fatalf("reloaded guard not in force: %v", res)
	}
	h.server.SetGuard(guard)
	// Wrong vaulted secret: the host refuses; the agent learns only that.
	res = call(h.botKey, sid, map[string]any{"target": "locked", "command": "uptime"})
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "auth failed") || strings.Contains(res["text"].(string), "wrong-pw") {
		t.Fatalf("%v", res)
	}
	// Several credentials: name one.
	if res := call(h.botKey, sid, map[string]any{"target": "twins", "command": "uptime"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "username") {
		t.Fatalf("%v", res)
	}
	if res := call(h.botKey, sid, map[string]any{"target": "twins", "command": "id", "username": "root"}); res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	// Ungranted target: refused; policy denies rogue outright.
	if res := call(h.botKey, sid, map[string]any{"target": "db-01", "command": "uptime"}); res["status"] != "denied" {
		t.Fatalf("db-01 is outside the rule: %v", res)
	}
	rsid := h.initialize(h.rogueKey)
	if res := call(h.rogueKey, rsid, map[string]any{"target": "sshd", "command": "uptime"}); res["status"] != "denied" {
		t.Fatalf("%v", res)
	}

	// The host saw exactly the allowed commands and one refused login.
	cmds := srv.Commands()
	if strings.Join(cmds, "|") != "uptime|exit 3|id" || srv.FailedAuths() != 1 {
		t.Fatalf("host ran %v, failed auths %d", cmds, srv.FailedAuths())
	}

	// Audit: command.blocked under the agent; no secret anywhere; chain intact.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	var blocked bool
	for _, e := range evs {
		d := e["detail"].(string)
		if e["action"] == "command.blocked" && e["actor"] == "bot" && strings.Contains(d, "rm -rf") {
			blocked = true
		}
		if strings.Contains(d, "vaulted-pw") || strings.Contains(d, "wrong-pw") {
			t.Fatalf("secret in audit: %s", d)
		}
	}
	if !blocked {
		t.Fatal("command.blocked not audited")
	}
	for _, ev := range mustChain(t, h) {
		if strings.Contains(ev.Detail, "vaulted-pw") {
			t.Fatal("secret in chain")
		}
	}
}
