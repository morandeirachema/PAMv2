package api_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec/sshtest"
)

// TestAGroupGivenLaterApproves is PAMv2's Phase 23 for agents: the groups a
// policy rule's `approvers:` admits are the groups on a person's row, and a
// row's groups now change after it is made. An approver put in the rule's
// group decides the agent's call with the token they already held; taken
// out, they are refused at their next request. Four-eyes is unchanged: the
// agent's owner, in the same group, still cannot approve its call. And a
// group never holds an agent: the route changes people's rows only.
func TestAGroupGivenLaterApproves(t *testing.T) {
	srv := sshtest.Start(t, "root", "vaulted-pw")
	h := newMCPHarnessWith(t, approvalPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second} })
	h.broker.WithApproval(h.st, h.vault, time.Hour)

	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	type person struct {
		Token string `json:"token"`
		User  struct {
			ID     int      `json:"id"`
			Groups []string `json:"groups"`
		} `json:"user"`
	}
	var bob, carol person
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver"}, &bob), 201)
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "auditor"}, &carol), 201)
	groups := func(key string, userID int, names ...string) int {
		t.Helper()
		if names == nil {
			names = []string{}
		}
		return h.do("PUT", fmt.Sprintf("/api/users/%d/groups", userID), key, map[string]any{"groups": names}, nil).StatusCode
	}
	park := func(command string) (callID string) {
		t.Helper()
		sid := h.initialize(h.botKey)
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": command}})
		res := callResult(t, out)
		if res["status"] != "pending_approval" {
			t.Fatalf("the call did not park: %v", res)
		}
		return res["call_id"].(string)
	}

	// Bob is an approver in no group: the rule does not admit him.
	call := park("systemctl restart nginx")
	h.want(h.do("POST", "/api/approvals/"+call+"/approve", bob.Token, nil, nil), 403)
	// Put in the rule's group, he decides with the token he held.
	if code := groups(adminKey, bob.User.ID, "sre-oncall"); code != 200 {
		t.Fatalf("giving bob the group: %d", code)
	}
	var decided map[string]any
	h.want(h.do("POST", "/api/approvals/"+call+"/approve", bob.Token, map[string]any{"reason": "change window"}, &decided), 200)
	if decided["status"] != "executed" || strings.Join(srv.Commands(), "|") != "systemctl restart nginx" {
		t.Fatalf("decided %v, the host ran %v", decided, srv.Commands())
	}
	var events []map[string]any
	h.want(h.do("GET", "/api/audit?limit=50", adminKey, nil, &events), 200)
	found := false
	for _, e := range events {
		if e["action"] == "user.groups_changed" && strings.Contains(e["detail"].(string), `user:bob added:"sre-oncall" groups:"sre-oncall"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("the change to bob's groups is not on record: %v", events)
	}

	// Four-eyes is unchanged: alice owns the agent, and the group does not
	// let her approve its call.
	if code := groups(adminKey, 1, "sre-oncall"); code != 200 {
		t.Fatalf("giving the owner the group: %d", code)
	}
	var alice person
	h.want(h.do("POST", "/api/users/1/rotate", adminKey, nil, &alice), 200)
	call = park("uptime")
	h.want(h.do("POST", "/api/approvals/"+call+"/approve", alice.Token, nil, nil), 403)

	// Taken out, bob is refused at his next request.
	if code := groups(adminKey, bob.User.ID); code != 200 {
		t.Fatalf("taking bob's groups: %d", code)
	}
	h.want(h.do("POST", "/api/approvals/"+call+"/approve", bob.Token, nil, nil), 403)
	if len(srv.Commands()) != 1 {
		t.Fatalf("a call ran with no approver left in the group: %v", srv.Commands())
	}

	// What the route refuses.
	for name, body := range map[string]any{
		"no list":          map[string]any{},
		"a role's name":    map[string]any{"groups": []string{"approver"}},
		"capitals":         map[string]any{"groups": []string{"SRE"}},
		"an underscore":    map[string]any{"groups": []string{"sre_oncall"}},
		"a colon and more": map[string]any{"groups": []string{"sre action:approved"}},
	} {
		if code := h.do("PUT", fmt.Sprintf("/api/users/%d/groups", bob.User.ID), adminKey, body, nil).StatusCode; code != 400 {
			t.Fatalf("%s: %d, want 400", name, code)
		}
	}
	h.want(h.do("PUT", "/api/users/9999/groups", adminKey, map[string]any{"groups": []string{"sre-oncall"}}, nil), 404)
	h.want(h.do("PUT", fmt.Sprintf("/api/users/%d/groups", bob.User.ID), carol.Token, map[string]any{"groups": []string{"sre-oncall"}}, nil), 403)
	h.want(h.do("PUT", fmt.Sprintf("/api/users/%d/groups", bob.User.ID), bob.Token, map[string]any{"groups": []string{"sre-oncall"}}, nil), 403)
	// Nor a role's name when a person is made.
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "dan", "role": "approver", "groups": []string{"admin"}}, nil), 400)
}

// TestInPamServerTheServerChangesTheGroups (the review of 2026-12-16): with
// the server's way given (Options.ServerGroups, as pam-server gives it), a
// change of groups here goes through it, under the caller's name, and this
// program writes no row of its own: the server records the change once and
// ends what it takes out of reach, which an administrator's reach can be.
func TestInPamServerTheServerChangesTheGroups(t *testing.T) {
	var calls []string
	h := newMCPHarnessWith(t, approvalPolicy, func(o *api.Options) {
		o.ServerGroups = func(ctx context.Context, actor string, id int64, change func([]string) []string) ([]string, []string, error) {
			after := change(nil)
			calls = append(calls, fmt.Sprintf("%s:%d:%v", actor, id, after))
			return nil, after, nil
		}
	})
	var bob struct {
		User struct {
			ID int `json:"id"`
		} `json:"user"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver"}, &bob), 201)
	h.want(h.do("PUT", fmt.Sprintf("/api/users/%d/groups", bob.User.ID), adminKey, map[string]any{"groups": []string{"dbas"}}, nil), 200)
	if len(calls) != 1 || !strings.HasSuffix(calls[0], fmt.Sprintf(":%d:[dbas]", bob.User.ID)) {
		t.Fatalf("the server's way was not taken: %v", calls)
	}
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit?limit=500", adminKey, nil, &evs), 200)
	for _, e := range evs {
		if e["action"] == "user.groups_changed" {
			t.Fatalf("this program wrote the server's row: %v", e)
		}
	}
}
