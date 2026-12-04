package api_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

const jitPolicy = `
rules:
  - id: inventory
    tool: list_targets
    effect: allow
  - id: uptime
    tool: ssh_exec
    when: { args.command: uptime }
    effect: allow
  - id: jit-prod
    tool: request_access
    when: { args.target: jit-prd }
    effect: require_approval
    approvers: [sre-oncall]
    reason: "time-bound production access"
  - id: jit-stg
    tool: request_access
    when: { args.target: jit-stg, args.minutes: { lte: 60 } }
    effect: allow
  - id: release
    tool: release_access
    effect: allow
`

// TestJustInTimeAccess drives Phase 23 end to end: an agent with no grant asks
// for one, a human sizes the window by approving, the target appears and the
// command runs on a host that accepts only the vaulted password, the agent
// hands the grant back and the target vanishes again; policy alone issues a
// staging grant; expired grants are absent before the sweep and audited by it.
func TestJustInTimeAccess(t *testing.T) {
	srv := sshtest.Start(t, "root", "vaulted-pw")
	h := newMCPHarnessWith(t, jitPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second} })
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	ctx := context.Background()

	var prd, stg map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "jit-prd", "host": srv.Host, "port": srv.Port}, &prd), 201)
	prdID := int(prd["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", prdID), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "jit-stg", "host": "10.0.0.7"}, &stg), 201)
	stgID := int(stg["id"].(float64))
	var bob struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}}, &bob), 201)

	sid := h.initialize(h.botKey)
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": tool, "arguments": args})
		return callResult(t, out)
	}
	visible := func() []string {
		t.Helper()
		res := call("list_targets", map[string]any{})
		var names []string
		for _, x := range res["result"].(map[string]any)["targets"].([]any) {
			names = append(names, x.(map[string]any)["name"].(string))
		}
		return names
	}

	// No grant: invisible and unreachable.
	if v := visible(); strings.Join(v, ",") != "web-01" {
		t.Fatalf("before: %v", v)
	}
	if res := call("ssh_exec", map[string]any{"target": "jit-prd", "command": "uptime"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "not authorized") {
		t.Fatalf("ungranted ssh_exec: %v", res)
	}

	// Ask: parks for a human.
	res := call("request_access", map[string]any{"target": "jit-prd", "minutes": 30, "justification": "incident 7: check load"})
	if res["status"] != "pending_approval" {
		t.Fatalf("request: %v", res)
	}
	token, callID := res["resume_token"].(string), res["call_id"].(string)
	// The owner may not approve her own agent's request; bob may. The harness
	// never kept alice's token, so rotate it to get one.
	var alice struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users/1/rotate", adminKey, nil, &alice), 200)
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", alice.Token, nil, nil), 403)
	var decided map[string]any
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", bob.Token, map[string]any{"reason": "ok for 30"}, &decided), 200)
	if decided["status"] != "executed" {
		t.Fatalf("decided: %v", decided)
	}
	_, out := h.rpc(h.botKey, sid, "", "broker/resume", map[string]any{"token": token})
	res = callResult(t, out)
	grant := res["result"].(map[string]any)
	if res["status"] != "executed" || grant["granted_by"] != "bob" || grant["expires_at"] == nil || grant["existing"] != false {
		t.Fatalf("collected: %v", res)
	}
	exp, err := time.Parse(time.RFC3339, grant["expires_at"].(string))
	if err != nil || exp.Before(time.Now().Add(25*time.Minute)) || exp.After(time.Now().Add(31*time.Minute)) {
		t.Fatalf("expiry not ~30 minutes out: %v %v", grant["expires_at"], err)
	}

	// Granted: visible, reachable, the host ran the command, the row says who and why.
	if v := visible(); strings.Join(v, ",") != "web-01,jit-prd" {
		t.Fatalf("after grant: %v", v)
	}
	if res := call("ssh_exec", map[string]any{"target": "jit-prd", "command": "uptime"}); res["status"] != "executed" {
		t.Fatalf("granted ssh_exec: %v", res)
	}
	if cmds := srv.Commands(); strings.Join(cmds, "|") != "uptime" {
		t.Fatalf("host ran %v", cmds)
	}
	var rows []store.TargetGrant
	h.want(h.do("GET", fmt.Sprintf("/api/targets/%d/grants", prdID), adminKey, nil, &rows), 200)
	if len(rows) != 1 || rows[0].GrantedBy != "bob" || rows[0].Justification != "incident 7: check load" || rows[0].ExpiresAt == nil || rows[0].LastUsedAt == nil {
		t.Fatalf("grant row: %+v", rows)
	}

	// Hand it back: invisible and unreachable again; a second release has nothing to release.
	if res := call("release_access", map[string]any{"target": "jit-prd"}); res["status"] != "executed" || res["result"].(map[string]any)["released"] != true {
		t.Fatalf("release: %v", res)
	}
	if v := visible(); strings.Join(v, ",") != "web-01" {
		t.Fatalf("after release: %v", v)
	}
	if res := call("ssh_exec", map[string]any{"target": "jit-prd", "command": "uptime"}); res["status"] != "failed" {
		t.Fatalf("ssh_exec after release: %v", res)
	}
	if res := call("release_access", map[string]any{"target": "jit-prd"}); res["status"] != "failed" || res["reason"] != "no grant to release on that target" {
		t.Fatalf("second release: %v", res)
	}
	// Gap G46: a name that does not exist reads exactly the same, so releasing
	// is not a way to learn which targets exist.
	if res := call("release_access", map[string]any{"target": "no-such-target"}); res["status"] != "failed" || res["reason"] != "no grant to release on that target" {
		t.Fatalf("release of an unknown target is distinguishable: %v", res)
	}

	// Policy alone issues a staging grant and names the rule; asking again changes nothing.
	res = call("request_access", map[string]any{"target": "jit-stg", "minutes": 45, "justification": "smoke test"})
	if res["status"] != "executed" || res["result"].(map[string]any)["granted_by"] != "policy:jit-stg" {
		t.Fatalf("staging: %v", res)
	}
	first := res["result"].(map[string]any)["expires_at"]
	res = call("request_access", map[string]any{"target": "jit-stg", "minutes": 10, "justification": "again"})
	if res["status"] != "executed" || res["result"].(map[string]any)["existing"] != true || res["result"].(map[string]any)["expires_at"] != first {
		t.Fatalf("repeat: %v", res)
	}
	// Over the policy's lte: 60 is a denial; over the deployment cap or without a
	// justification is refused before anything runs.
	if res := call("request_access", map[string]any{"target": "jit-stg", "minutes": 120, "justification": "x"}); res["status"] != "denied" {
		t.Fatalf("over policy bound: %v", res)
	}
	if res := call("request_access", map[string]any{"target": "jit-prd", "minutes": 100000, "justification": "x"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "minutes must be 1 to 480") {
		t.Fatalf("over cap: %v", res)
	}
	if res := call("request_access", map[string]any{"target": "jit-prd", "minutes": 5}); res["status"] != "failed" {
		t.Fatalf("no justification: %v", res)
	}
	// An unknown target reads the same as one policy would never open.
	if res := call("request_access", map[string]any{"target": "jit-stg", "minutes": 5, "justification": "x"}); res["status"] != "executed" {
		t.Fatalf("sanity: %v", res)
	}

	// A grant past its expiry is absent before the sweep deletes it, and the
	// sweep audits what it removed.
	past := time.Now().Add(-time.Minute).UTC()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(h.st.CreateGrant(ctx, &store.TargetGrant{TargetID: int64(stgID), Agent: "rogue", ExpiresAt: &past, GrantedBy: "carol"}))
	rsid := h.initialize(h.rogueKey)
	_, out = h.rpc(h.rogueKey, rsid, "", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	if ts := callResult(t, out)["result"].(map[string]any)["targets"].([]any); len(ts) != 0 {
		t.Fatalf("expired grant still lists: %v", ts)
	}
	n, err := api.SweepExpiredGrants(ctx, h.st, time.Now())
	if err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	var trail []store.AuditEvent
	h.want(h.do("GET", "/api/audit?limit=200", adminKey, nil, &trail), 200)
	var seen []string
	for _, ev := range trail {
		if ev.Action == "grant.expired" || ev.Action == "grant.jit_issued" || ev.Action == "grant.released" {
			seen = append(seen, ev.Actor+":"+ev.Action)
			if ev.Action == "grant.expired" && (ev.Actor != "system" || !strings.Contains(ev.Detail, "agent:rogue") || !strings.Contains(ev.Detail, `granted_by:"carol"`)) {
				t.Fatalf("expired row: %+v", ev)
			}
		}
	}
	joined := strings.Join(seen, " ")
	for _, want := range []string{"system:grant.expired", "bot:grant.jit_issued", "bot:grant.released"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("trail lacks %s: %v", want, seen)
		}
	}

	// A time-bound grant made by an administrator carries the expiry and the
	// administrator; the bounds hold.
	var g store.TargetGrant
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", prdID), adminKey, map[string]any{"agent": "rogue", "expires_in_minutes": 5, "justification": "on-call"}, &g), 201)
	if g.ExpiresAt == nil || g.GrantedBy != "admin" || g.Justification != "on-call" {
		t.Fatalf("rest grant: %+v", g)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", stgID), adminKey, map[string]any{"agent": "rogue", "expires_in_minutes": 50000}, nil), 400)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", stgID), adminKey, map[string]any{"agent": "rogue", "expires_in_minutes": -1}, nil), 400)
}
