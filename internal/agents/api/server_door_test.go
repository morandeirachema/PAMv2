package api_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
)

const doorPolicy = `
rules:
  - id: gated-needs-a-human
    tool: ssh_exec
    agents: [bot]
    when: { args.target: srv-gated }
    effect: require_approval
    approvers: [sre-oncall]
    ttl_seconds: 120
  - id: bot-ssh
    tool: ssh_exec
    agents: [bot]
    effect: allow
  - id: bot-winrm
    tool: winrm_exec
    agents: [bot]
    effect: allow
  - id: bot-list
    tool: list_targets
    effect: allow
`

// fakeDoor is the server's door as pam-server gives it: the server holds
// srv-01, srv-gated and web-01 for bot, and records every call handed over.
type fakeDoor struct {
	mu    sync.Mutex
	calls []string
}

func (d *fakeDoor) Reaches(_ context.Context, agent, name string) (bool, error) {
	return agent == "bot" && (name == "srv-01" || name == "srv-gated" || name == "web-01"), nil
}

func (d *fakeDoor) Targets(_ context.Context, agent string) ([]map[string]any, error) {
	if agent != "bot" {
		return nil, nil
	}
	return []map[string]any{
		{"name": "srv-01", "kind": "ssh", "host": "10.9.0.1", "port": 22},
		{"name": "web-01", "kind": "ssh", "host": "10.9.0.2", "port": 22},
	}, nil
}

func (d *fakeDoor) Exec(_ context.Context, tool, agent, approvedBy string, args map[string]any) (map[string]any, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, fmt.Sprintf("%s %s %s approved:%s", tool, agent, args["target"], approvedBy))
	return map[string]any{"target": args["target"], "output": "from the server", "exit_code": 0}, false, nil
}

func (d *fakeDoor) called() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

// TestToolsReachTheServersTargetsThroughItsDoor (PAMv2's Phase 5, step 3):
// in pam-server, ssh_exec and winrm_exec hand a target this program does not
// hold, and the server holds for the agent, to the server's own door, inside
// this program's policy, approvals and chain; a name both inventories hold is
// refused; a target neither holds is this program's own refusal, the server
// never asked to run anything; and a person's approval of a call travels to
// the door, where it stands in for an access request.
func TestToolsReachTheServersTargetsThroughItsDoor(t *testing.T) {
	door := &fakeDoor{}
	h := newMCPHarnessWith(t, doorPolicy, func(o *api.Options) { o.ServerDoor = door })
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	sid := h.initialize(h.botKey)
	call := func(tool, target string) map[string]any {
		t.Helper()
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": tool, "arguments": map[string]any{"target": target, "command": "uptime"}})
		return callResult(t, out)
	}

	if res := call("ssh_exec", "srv-01"); res["isError"] != false || !strings.Contains(fmt.Sprint(res), "from the server") {
		t.Fatalf("a server target through the door: %v", res)
	}
	if res := call("winrm_exec", "srv-01"); res["isError"] != false {
		t.Fatalf("winrm_exec through the door: %v", res)
	}
	if res := call("ssh_exec", "web-01"); res["isError"] != true || !strings.Contains(fmt.Sprint(res), "in this program's inventory and in the server's") {
		t.Fatalf("a name both inventories hold: %v", res)
	}
	if res := call("ssh_exec", "nowhere"); res["isError"] != true {
		t.Fatalf("a target neither holds: %v", res)
	}
	// list_targets names the server's targets too, marked, and a name this
	// program holds once.
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	if listed := fmt.Sprint(callResult(t, out)); !strings.Contains(listed, "srv-01") || !strings.Contains(listed, "inventory:server") || strings.Count(listed, "name:web-01") != 1 {
		t.Fatalf("list_targets: %s", listed)
	}
	want := []string{"ssh_exec bot srv-01 approved:", "winrm_exec bot srv-01 approved:"}
	if got := door.called(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("the door ran %v, want %v", got, want)
	}

	// A call the policy parks: the door runs it once a person approves, and
	// is told who did.
	var bob struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}}, &bob), 201)
	res := call("ssh_exec", "srv-gated")
	if res["status"] != "pending_approval" {
		t.Fatalf("the gated call did not park: %v", res)
	}
	if n := len(door.called()); n != 2 {
		t.Fatalf("the door ran a parked call before anyone approved it: %d calls", n)
	}
	var decided map[string]any
	h.want(h.do("POST", "/api/approvals/"+res["call_id"].(string)+"/approve", bob.Token, map[string]any{"reason": "change window"}, &decided), 200)
	if got := door.called(); decided["status"] != "executed" || len(got) != 3 || got[2] != "ssh_exec bot srv-gated approved:bob" {
		t.Fatalf("the approved call: %v; the door ran %v", decided, got)
	}
}
