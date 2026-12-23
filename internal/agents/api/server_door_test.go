package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/httpexec"
	"github.com/morandeirachema/pamv2/internal/agents/mcp"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/inventory"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/auth"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	servermem "github.com/morandeirachema/pamv2/internal/store/memstore"
)

const doorPolicy = `
rules:
  - id: gated-needs-a-human
    tool: ssh_exec
    agents: [bot]
    when: { args.target: web-gated }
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
  - id: bot-http
    tool: http_call
    agents: [bot]
    effect: allow
  - id: bot-list
    tool: list_targets
    effect: allow
`

// fakeDoor is the server's door as pam-server gives it: it lets bot reach the
// targets named in reaches, admits the credentials named in admits (none for
// a target not named there), and records every call it runs.
type fakeDoor struct {
	mu      sync.Mutex
	reaches []string
	admits  map[string][]int64
	refusal error
	calls   []string
}

func (d *fakeDoor) Reaches(_ context.Context, agent, name string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return agent == "bot" && slices.Contains(d.reaches, name), nil
}

func (d *fakeDoor) AdmitIDs(_ context.Context, _, name, _ string) ([]int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.refusal != nil {
		return nil, d.refusal
	}
	return d.admits[name], nil
}

func (d *fakeDoor) UsableIDs(_ context.Context, _, name string) ([]int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.admits[name], nil
}

func (d *fakeDoor) Reach(_ context.Context, agents []string) (map[string][]auth.Reach, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[string][]auth.Reach{}
	for _, a := range agents {
		if a != "bot" {
			continue
		}
		for i, name := range d.reaches {
			out[a] = append(out[a], auth.Reach{Target: serverstore.Target{ID: int64(i + 1), Name: name}, Via: auth.ReachViaGrant, SubjectType: "agent", Subject: a})
		}
	}
	return out, nil
}

func (d *fakeDoor) Exec(_ context.Context, tool, agent, approvedBy string, args map[string]any) (map[string]any, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	call := fmt.Sprintf("%s %s %s approved:%s", tool, agent, args["target"], approvedBy)
	if user, named := args["username"]; named {
		call += fmt.Sprintf(" as:%v", user)
	}
	d.calls = append(d.calls, call)
	return map[string]any{"target": args["target"], "output": "from the server", "exit_code": 0}, false, nil
}

func (d *fakeDoor) called() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

// newOneInventoryHarness is the MCP harness as pam-server runs this program
// (PAMv2's Phase 5): its targets, credentials and grants are the server
// store's (inventory.Over), and the server's door decides who reaches what.
func newOneInventoryHarness(t *testing.T, policyYAML string, door api.ServerDoor, tweak func(*api.Options)) (*mcpHarness, serverstore.Store) {
	t.Helper()
	srv := servermem.New()
	h := newMCPHarnessStore(t, policyYAML, func(o *api.Options) {
		o.ServerDoor = door
		if tweak != nil {
			tweak(o)
		}
	}, func(own *memstore.Memstore) store.Store { return inventory.Over(own, srv) })
	return h, srv
}

// TestInPamServerTheInventoryIsOneAndTheServerDecides (PAMv2's Phase 5, step
// 5c): in pam-server this program's targets, credentials and grants are the
// server's rows; who reaches a target is the server's answer (its door's
// Reaches), a target a person stopped stays stopped, ssh_exec and winrm_exec
// run through the server's tools, every other tool opens only the
// credentials the door admits, and a person's approval of a call travels to
// the door.
func TestInPamServerTheInventoryIsOneAndTheServerDecides(t *testing.T) {
	stub := &stubAPI{revoked: map[string]bool{}}
	upstream := httptest.NewTLSServer(stub)
	defer upstream.Close()
	pool := upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	door := &fakeDoor{reaches: []string{"web-01", "web-gated", "crm"}, admits: map[string][]int64{}}
	h, srv := newOneInventoryHarness(t, doorPolicy, door, func(o *api.Options) {
		o.Upstream = mcp.ClientConfig{CA: pool}
		o.HTTP = httpexec.Config{Timeout: 5 * time.Second, MaxBytes: 4096, CA: pool}
	})
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	ctx := context.Background()

	// What the harness made through this program's API is the server's.
	web, err := srv.GetTargetByName(ctx, "web-01")
	if err != nil || web.Protocol != "ssh" || web.OSType != "linux" {
		t.Fatalf("web-01 in the server's store: %+v %v", web, err)
	}
	if gs, err := srv.ListAgentGrants(ctx, web.ID); err != nil || len(gs) != 1 || gs[0].Subject != "bot" || gs[0].SubjectType != serverstore.GrantSubjectAgent {
		t.Fatalf("bot's grant in the server's store: %+v %v", gs, err)
	}
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "web-gated", "host": "10.0.0.6"}, nil), 201)

	sid := h.initialize(h.botKey)
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": tool, "arguments": args})
		return callResult(t, out)
	}
	ssh := func(target string) map[string]any {
		return call("ssh_exec", map[string]any{"target": target, "command": "uptime"})
	}

	if res := ssh("web-01"); res["isError"] != false || !strings.Contains(fmt.Sprint(res), "from the server") {
		t.Fatalf("ssh_exec through the server's tool: %v", res)
	}
	if res := call("winrm_exec", map[string]any{"target": "web-01", "command": "whoami"}); res["isError"] != false {
		t.Fatalf("winrm_exec through the server's tool: %v", res)
	}
	// The account a call names is the server's to honour, so it travels too.
	for _, tool := range []string{"ssh_exec", "winrm_exec"} {
		if res := call(tool, map[string]any{"target": "web-01", "command": "id", "username": "lowpriv"}); res["isError"] != false {
			t.Fatalf("%s as a named account: %v", tool, res)
		}
		if got, want := door.called(), tool+" bot web-01 approved: as:lowpriv"; got[len(got)-1] != want {
			t.Fatalf("the door was asked for %q, want %q", got[len(got)-1], want)
		}
	}
	// db-01 is the server's too, but the server does not let bot reach it.
	if res := ssh("db-01"); res["isError"] != true {
		t.Fatalf("a target the server does not let bot reach: %v", res)
	}
	// A target a person stopped is stopped, whatever the server's reach.
	path := fmt.Sprintf("/api/targets/%d", web.ID)
	h.want(h.do("POST", path+"/disable", adminKey, map[string]any{"reason": "incident"}, nil), 200)
	if res := ssh("web-01"); res["isError"] != true {
		t.Fatalf("a stopped target: %v", res)
	}
	h.want(h.do("POST", path+"/enable", adminKey, nil, nil), 200)
	if got := door.called(); len(got) != 4 {
		t.Fatalf("the door ran %v; only the four calls it was meant to", got)
	}

	// list_targets names what the server lets bot reach, and nothing else.
	listed := fmt.Sprint(call("list_targets", map[string]any{}))
	if !strings.Contains(listed, "name:web-01") || strings.Contains(listed, "db-01") || strings.Contains(listed, "inventory:") {
		t.Fatalf("list_targets: %s", listed)
	}

	// http_call opens the target's credential only when the door admits it.
	var crm map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "crm", "kind": "http", "url": upstream.URL + "/api", "allow": []string{"GET /v1/items/*"}}, &crm), 201)
	crmID := int(crm["id"].(float64))
	var cred map[string]any
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", crmID), adminKey, map[string]any{"secret": httpSecret}, &cred), 201)
	get := func() map[string]any {
		return call("http_call", map[string]any{"target": "crm", "method": "GET", "path": "/v1/items/7"})
	}
	if res := get(); res["isError"] != true || len(stub.requests()) != 0 {
		t.Fatalf("a credential the door does not admit was opened: %v (%d requests)", res, len(stub.requests()))
	}
	door.mu.Lock()
	door.admits["crm"] = []int64{int64(cred["id"].(float64))}
	door.mu.Unlock()
	if res := get(); res["isError"] != false || len(stub.requests()) != 1 {
		t.Fatalf("an admitted credential: %v (%d requests)", res, len(stub.requests()))
	}
	door.mu.Lock()
	door.refusal = errors.New(`target "crm" requires an approved access request`)
	door.mu.Unlock()
	if res := get(); res["isError"] != true || !strings.Contains(fmt.Sprint(res), "access request") || len(stub.requests()) != 1 {
		t.Fatalf("the door's refusal: %v", res)
	}

	// A call the policy parks: the server's tool runs it once a person
	// approves, and is told who did.
	var bob struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}}, &bob), 201)
	res := ssh("web-gated")
	if res["status"] != "pending_approval" {
		t.Fatalf("the gated call did not park: %v", res)
	}
	var decided map[string]any
	h.want(h.do("POST", "/api/approvals/"+res["call_id"].(string)+"/approve", bob.Token, map[string]any{"reason": "change window"}, &decided), 200)
	if got := door.called(); decided["status"] != "executed" || len(got) != 5 || got[4] != "ssh_exec bot web-gated approved:bob" {
		t.Fatalf("the approved call: %v; the door ran %v", decided, got)
	}
}
