package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// delegationPolicy: three agents may delegate (and only for up to 30
// minutes); listing is open; list_credentials only for a call orch delegated;
// ssh to prd needs a human, ssh elsewhere is allowed; db_query has no rule.
const delegationPolicy = `
rules:
  - id: orchestrators-delegate
    tool: delegate
    agents: [orch, worker, helper]
    when: { args.minutes: { lte: 30 } }
    effect: allow
  - id: inv
    tool: list_targets
    effect: allow
  - id: creds-when-delegated-by-orch
    tool: list_credentials
    when: { caller.delegator: orch }
    effect: allow
  - id: prod-needs-a-human
    tool: ssh_exec
    when: { args.target: prd }
    effect: require_approval
    approvers: [sre]
  - id: ssh-elsewhere
    tool: ssh_exec
    effect: allow
`

// delegationRig is the harness plus the cast: olivia owns orch (and h3),
// wendy owns worker, hank owns helper, sam only approves, carol audits. prd is
// granted to orch, worker, helper and h3; stg to worker alone.
type delegationRig struct {
	*mcpHarness
	ssh                       *sshtest.Server
	keys                      map[string]string // agent -> its own key
	ids                       map[string]int    // agent -> id
	olivia, wendy, sam, carol string            // human tokens
}

func newDelegationRig(t *testing.T) *delegationRig {
	t.Helper()
	srv := sshtest.Start(t, "root", "vaulted-pw")
	h := newMCPHarnessWith(t, delegationPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second} })
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	r := &delegationRig{mcpHarness: h, ssh: srv, keys: map[string]string{}, ids: map[string]int{}}
	token := func(user, role string, groups ...string) string {
		var u struct {
			Token string `json:"token"`
		}
		h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": user, "role": role, "groups": groups}, &u), 201)
		return u.Token
	}
	r.olivia, r.wendy, r.sam = token("olivia", "approver", "sre"), token("wendy", "approver", "sre"), token("sam", "approver", "sre")
	_ = token("hank", "approver", "sre")
	r.carol = token("carol", "auditor")
	for _, a := range [][2]string{{"orch", "olivia"}, {"worker", "wendy"}, {"helper", "hank"}, {"h3", "olivia"}} {
		var ag struct {
			Agent map[string]any `json:"agent"`
			Key   string         `json:"key"`
		}
		h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": a[0], "owner": a[1]}, &ag), 201)
		r.keys[a[0]], r.ids[a[0]] = ag.Key, int(ag.Agent["id"].(float64))
	}
	r.keys["rogue"] = h.rogueKey
	target := func(name string, agents ...string) {
		var tgt map[string]any
		h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": name, "host": srv.Host, "port": srv.Port}, &tgt), 201)
		id := int(tgt["id"].(float64))
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
		for _, a := range agents {
			h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": a}, nil), 201)
		}
	}
	target("prd", "orch", "worker", "helper", "h3")
	target("stg", "worker")
	return r
}

// call runs one tools/call as the bearer on a fresh session and flattens it.
func (r *delegationRig) call(bearer, tool string, args map[string]any) map[string]any {
	r.t.Helper()
	sid := r.initialize(bearer)
	return callResult(r.t, mustRPC(r.mcpHarness, bearer, sid, "tools/call", map[string]any{"name": tool, "arguments": args}))
}

// delegate mints a delegation from the bearer and returns the token and id.
func (r *delegationRig) delegate(bearer, child string, minutes int, tools ...string) (string, int) {
	r.t.Helper()
	res := r.call(bearer, "delegate", map[string]any{"agent": child, "minutes": minutes, "tools": tools})
	if res["status"] != "executed" {
		r.t.Fatalf("delegate to %s: %v", child, res)
	}
	out := res["result"].(map[string]any)
	return out["token"].(string), int(out["delegation"].(float64))
}

// status is the HTTP status of a tools/list made with the bearer.
func (r *delegationRig) status(bearer string) int {
	r.t.Helper()
	resp, _ := r.rpc(bearer, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	return resp.StatusCode
}

func (r *delegationRig) trail() []map[string]any {
	r.t.Helper()
	var audit []map[string]any
	r.want(r.do("GET", "/api/audit?limit=5000", adminKey, nil, &audit), 200)
	return audit
}

// TestDelegateMintsANarrowedBearer: the parent mints, the child authenticates
// as itself with the chain attached, sees and reaches only the intersection,
// and every record names the chain.
func TestDelegateMintsANarrowedBearer(t *testing.T) {
	r := newDelegationRig(t)

	// What may not be delegated is refused before anything is minted.
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"agent": "worker", "minutes": 10, "tools": []string{"db_query"}}, "cannot be delegated"}, // no rule lets orch call it
		{map[string]any{"agent": "worker", "minutes": 10, "tools": []string{"no_such_tool"}}, "cannot be delegated"},
		{map[string]any{"agent": "orch", "minutes": 10, "tools": []string{"list_targets"}}, "itself"},
		{map[string]any{"agent": "ghost", "minutes": 10, "tools": []string{"list_targets"}}, "not available"},
		{map[string]any{"agent": "worker", "minutes": 61, "tools": []string{"list_targets"}}, "above"}, // the schema's maximum (PAM_DELEGATION_MAX_MIN)
		{map[string]any{"agent": "worker", "minutes": 10, "tools": []string{}}, "at least one"},
		{map[string]any{"agent": "worker", "minutes": 10, "tools": []string{"list_targets"}, "extra": true}, "not declared"},
	} {
		res := r.call(r.keys["orch"], "delegate", c.args)
		if res["status"] != "failed" || !strings.Contains(res["reason"].(string), c.want) {
			t.Fatalf("%v: %v", c.args, res)
		}
	}
	// Policy decides who may delegate and for how long, like any tool.
	if res := r.call(r.keys["orch"], "delegate", map[string]any{"agent": "worker", "minutes": 31, "tools": []string{"list_targets"}}); res["status"] != "denied" {
		t.Fatalf("31 minutes: %v", res)
	}
	if res := r.call(r.keys["rogue"], "delegate", map[string]any{"agent": "worker", "minutes": 5, "tools": []string{"list_targets"}}); res["status"] != "denied" {
		t.Fatalf("rogue delegated: %v", res)
	}
	var none []store.Delegation
	r.want(r.do("GET", "/api/delegations", adminKey, nil, &none), 200)
	if len(none) != 0 {
		t.Fatalf("refusals minted %v", none)
	}

	res := r.call(r.keys["orch"], "delegate", map[string]any{"agent": "worker", "minutes": 10, "tools": []string{"ssh_exec", "list_targets", "list_credentials", "list_targets"}})
	if res["status"] != "executed" || res["redactions"] != nil {
		t.Fatalf("mint: %v", res)
	}
	out := res["result"].(map[string]any)
	token := out["token"].(string)
	if !strings.HasPrefix(token, agentid.DelegationTokenPrefix) || len(token) != len(agentid.DelegationTokenPrefix)+64 ||
		out["actor_chain"] != "orch>worker" || fmt.Sprint(out["tools"]) != "[list_credentials list_targets ssh_exec]" || out["agent"] != "worker" {
		t.Fatalf("minted: %v", out)
	}
	if exp, err := time.Parse(time.RFC3339, out["expires_at"].(string)); err != nil || exp.Before(time.Now().Add(9*time.Minute)) || exp.After(time.Now().Add(11*time.Minute)) {
		t.Fatalf("expires_at: %v", out["expires_at"])
	}
	// Only the hash is kept; the listing never carries the bearer.
	var rows []map[string]any
	r.want(r.do("GET", "/api/delegations", r.carol, nil, &rows), 200)
	if len(rows) != 1 || rows[0]["status"] != "live" || rows[0]["root_owner"] != "olivia" || rows[0]["actor_chain"] != "orch>worker" || strings.Contains(fmt.Sprint(rows), token) {
		t.Fatalf("listing: %v", rows)
	}

	// The child's surface is the delegated subset, narrowed again by policy.
	sid := r.initialize(token)
	_, lst := r.rpc(token, sid, "", "tools/list", nil)
	if names := strings.Join(ruledTools(t, lst), ","); names != "list_credentials,list_targets,ssh_exec" {
		t.Fatalf("child tools: %s", names)
	}
	// Its session belongs to the delegation, not to the child's own key.
	if resp, _ := r.rpc(r.keys["worker"], sid, "", "tools/list", nil); resp.StatusCode != 404 {
		t.Fatalf("the child's own key drove the delegated session: %d", resp.StatusCode)
	}
	// Targets: worker holds prd and stg, orch holds prd: the child sees prd.
	lt := callResult(t, mustRPC(r.mcpHarness, token, sid, "tools/call", map[string]any{"name": "list_targets"}))
	if ts := lt["result"].(map[string]any)["targets"].([]any); len(ts) != 1 || ts[0].(map[string]any)["name"] != "prd" {
		t.Fatalf("child targets: %v", ts)
	}
	// stg is granted to the child but not to its delegator: unreachable.
	stg := callResult(t, mustRPC(r.mcpHarness, token, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "stg", "command": "id"}}))
	if stg["status"] != "failed" || !strings.Contains(stg["reason"].(string), "not authorized") || len(r.ssh.Commands()) != 0 {
		t.Fatalf("stg through a delegation: %v (host ran %v)", stg, r.ssh.Commands())
	}
	// With its own key the child does reach stg: the narrowing is the delegation's.
	if own := r.call(r.keys["worker"], "ssh_exec", map[string]any{"target": "stg", "command": "id"}); own["status"] != "executed" {
		t.Fatalf("worker's own key on stg: %v", own)
	}
	// Outside the subset: denied before policy, and so is delegating further.
	for _, tool := range []string{"delegate", "request_access"} {
		d := callResult(t, mustRPC(r.mcpHarness, token, sid, "tools/call", map[string]any{"name": tool, "arguments": map[string]any{}}))
		if d["status"] != "denied" || d["reason"] != broker.ReasonNotDelegated {
			t.Fatalf("%s outside the subset: %v", tool, d)
		}
	}
	// caller.delegator: list_credentials is open to calls orch delegated only.
	creds := callResult(t, mustRPC(r.mcpHarness, token, sid, "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "prd"}}))
	if creds["status"] != "executed" || creds["rule_id"] != "creds-when-delegated-by-orch" {
		t.Fatalf("delegated list_credentials: %v", creds)
	}
	if own := r.call(r.keys["worker"], "list_credentials", map[string]any{"target": "prd"}); own["status"] != "denied" {
		t.Fatalf("worker's own key read credentials: %v", own)
	}

	// The chain: actor is the child, on behalf of the root owner, with the chain.
	var executed, refused bool
	for _, ev := range mustChain(t, r.mcpHarness) {
		if ev.Actor != "worker" || !strings.Contains(ev.Detail, "actor_chain:") {
			continue
		}
		if ev.OnBehalfOf != "olivia" || !strings.Contains(ev.Detail, "actor_chain:orch>worker") {
			t.Fatalf("delegated chain row: %+v", ev)
		}
		executed = executed || (ev.Action == broker.ActionToolCallExecuted && strings.Contains(ev.Detail, `tool:"list_targets"`))
		refused = refused || (ev.Action == broker.ActionToolCallDenied && strings.Contains(ev.Detail, "tool not delegated"))
	}
	if !executed || !refused {
		t.Fatalf("chain rows missing: executed=%v refused=%v", executed, refused)
	}
	if v, err := r.broker.Chain().Verify(t.Context(), 0); err != nil || !v.OK {
		t.Fatalf("chain does not verify: %+v %v", v, err)
	}
	// The trail: the issuance under the parent, the child's rows with the chain.
	var issued, childRow bool
	for _, ev := range r.trail() {
		d := ev["detail"].(string)
		if ev["action"] == store.ActionDelegationIssued && ev["actor"] == "orch" && strings.Contains(d, "parent:orch child:worker actor_chain:orch>worker") &&
			strings.Contains(d, "root_owner:\"olivia\"") && strings.Contains(d, "granted_by:\"policy:orchestrators-delegate\"") && !strings.Contains(d, token) {
			issued = true
		}
		if ev["action"] == broker.ActionToolCallExecuted && ev["actor"] == "worker" && strings.Contains(d, "actor_chain:orch>worker") {
			childRow = true
		}
	}
	if !issued || !childRow {
		t.Fatalf("trail: issued=%v child=%v", issued, childRow)
	}
}

// TestDelegationFourEyes: a call parked under a delegation is on behalf of
// the root owner; neither the root owner nor the child's owner may approve
// it; an approver outside the chain does, and the execution is the child's.
func TestDelegationFourEyes(t *testing.T) {
	r := newDelegationRig(t)
	token, _ := r.delegate(r.keys["orch"], "worker", 10, "ssh_exec")
	sid := r.initialize(token)
	res := callResult(t, mustRPC(r.mcpHarness, token, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "systemctl restart nginx"}}))
	if res["status"] != "pending_approval" {
		t.Fatalf("park: %v", res)
	}
	callID, resume := res["call_id"].(string), res["resume_token"].(string)
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", r.sam, nil, &queue), 200)
	if len(queue) != 1 || queue[0]["agent"] != "worker" || queue[0]["owner"] != "olivia" || queue[0]["actor_chain"] != "orch>worker" {
		t.Fatalf("queue: %v", queue)
	}
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.olivia, nil, nil), 403) // the root owner
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.wendy, nil, nil), 403)  // the child's owner
	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.sam, nil, &decided), 200)
	if decided["status"] != "executed" || strings.Join(r.ssh.Commands(), "|") != "systemctl restart nginx" {
		t.Fatalf("decided %v, host ran %v", decided, r.ssh.Commands())
	}
	got := callResult(t, mustRPC(r.mcpHarness, token, sid, "broker/resume", map[string]any{"token": resume}))
	if got["status"] != "executed" {
		t.Fatalf("collect: %v", got)
	}
	// Every row of that call, the refusals and the decision included, carries the chain.
	rows := 0
	for _, ev := range mustChain(t, r.mcpHarness) {
		if strings.Contains(ev.Detail, "call:"+callID) {
			rows++
			if !strings.Contains(ev.Detail, "actor_chain:orch>worker") || ev.Actor != "worker" || ev.OnBehalfOf != "olivia" {
				t.Fatalf("row without the chain: %+v", ev)
			}
		}
	}
	if rows < 6 { // pending, two refusals, granted, requested, executed (+ resumed)
		t.Fatalf("only %d rows for the call", rows)
	}
}

// TestStoppingTheParentStopsTheChild: disabling the parent pauses the child;
// killing it, on another replica too, ends the child, withdraws the child's
// parked call and revokes the delegation for good; retiring it does the same.
func TestStoppingTheParentStopsTheChild(t *testing.T) {
	r := newDelegationRig(t)
	b := replicaWithAlerts(t, r.mcpHarness, delegationPolicy, alert.NewRecorder())
	agentPath := func(name, verb string) string { return fmt.Sprintf("/api/agents/%d/%s", r.ids[name], verb) }

	// Disable is a pause: the child is refused while the parent is stopped.
	token, _ := r.delegate(r.keys["orch"], "worker", 10, "list_targets", "ssh_exec")
	if r.status(token) != 200 {
		t.Fatal("fresh delegation refused")
	}
	r.want(r.do("POST", agentPath("orch", "disable"), adminKey, nil, nil), 200)
	if b.rpcStatus(token) != 401 {
		t.Fatal("child authenticated while its delegator was disabled")
	}
	r.want(r.do("POST", agentPath("orch", "enable"), adminKey, nil, nil), 200)
	if b.rpcStatus(token) != 200 {
		t.Fatal("child still refused after the delegator was re-enabled")
	}

	// Kill: the child parks a call, the parent is killed on A, B refuses the child.
	sid := r.initialize(token)
	res := callResult(t, mustRPC(r.mcpHarness, token, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "reboot"}}))
	if res["status"] != "pending_approval" {
		t.Fatalf("park: %v", res)
	}
	callID := res["call_id"].(string)
	var killed map[string]any
	r.want(r.do("POST", agentPath("orch", "kill"), r.sam, map[string]any{"reason": "incident 7"}, &killed), 200)
	if killed["parked_withdrawn"].(float64) != 1 {
		t.Fatalf("kill withdrew %v", killed)
	}
	if b.rpcStatus(token) != 401 {
		t.Fatal("child authenticated on B after its delegator was killed on A")
	}
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", adminKey, nil, &queue), 200)
	if len(queue) != 0 {
		t.Fatalf("the child's parked call survived the kill: %v", queue)
	}
	withdrawn := false
	for _, ev := range mustChain(t, r.mcpHarness) {
		withdrawn = withdrawn || (ev.Action == broker.ActionToolCallWithdrawn && strings.Contains(ev.Detail, "call:"+callID) && strings.Contains(ev.Detail, "actor_chain:orch>worker"))
	}
	if !withdrawn || len(r.ssh.Commands()) != 0 {
		t.Fatalf("withdrawn=%v host ran %v", withdrawn, r.ssh.Commands())
	}
	// Re-enabling the parent does not bring the bearer back: the kill revoked it.
	r.want(r.do("POST", agentPath("orch", "enable"), adminKey, nil, nil), 200)
	if r.status(token) != 401 {
		t.Fatal("a killed parent's delegation came back with the parent")
	}
	var rows []store.Delegation
	r.want(r.do("GET", "/api/delegations?agent=worker", adminKey, nil, &rows), 200)
	if len(rows) != 1 || rows[0].RevokedBy != "sam" || rows[0].RevokedAt == nil {
		t.Fatalf("after kill: %+v", rows)
	}
	killRow := false
	for _, ev := range r.trail() {
		killRow = killRow || (ev["action"] == store.ActionAgentKilled && strings.Contains(ev["detail"].(string), "parked:1 delegations:1"))
	}
	if !killRow {
		t.Fatal("agent.killed does not count the revoked delegation")
	}

	// Retire: terminal, and the child of the retired agent is refused.
	token, _ = r.delegate(r.keys["orch"], "worker", 10, "list_targets")
	if r.status(token) != 200 {
		t.Fatal("second delegation refused")
	}
	r.want(r.do("POST", agentPath("orch", "retire"), adminKey, nil, nil), 200)
	if b.rpcStatus(token) != 401 {
		t.Fatal("child authenticated after its delegator was retired")
	}
	// The child's own key is untouched by any of it.
	if r.status(r.keys["worker"]) != 200 {
		t.Fatal("the child's own key was stopped with its delegator")
	}
}

// rpcStatus is the HTTP status of an initialize made with the bearer.
func (h *mcpHarness) rpcStatus(bearer string) int {
	h.t.Helper()
	resp, _ := h.rpc(bearer, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	return resp.StatusCode
}

// TestDelegationExpiryAndRevoke: an expired delegation authenticates nothing
// before any sweep, the sweep removes and audits it; a human revocation ends
// the bearer, everything nested under it and their parked calls.
func TestDelegationExpiryAndRevoke(t *testing.T) {
	r := newDelegationRig(t)
	ctx := t.Context()

	// Expired: refused at once, swept and audited by the minute ticker's function.
	stale := agentid.NewDelegationToken()
	if err := r.st.CreateDelegation(ctx, &store.Delegation{TokenHash: auth.TokenHash(stale), Parent: "orch", Child: "worker", Tools: []string{"list_targets"},
		ActorChain: "orch>worker", RootOwner: "olivia", ExpiresAt: time.Now().Add(-time.Second)}); err != nil {
		t.Fatal(err)
	}
	if r.status(stale) != 401 {
		t.Fatal("expired delegation authenticated")
	}
	short, shortID := r.delegate(r.keys["orch"], "worker", 1, "list_targets")
	if r.status(short) != 200 {
		t.Fatal("one-minute delegation refused")
	}
	n, err := api.SweepExpiredDelegations(ctx, r.st, time.Now().Add(2*time.Minute))
	if err != nil || n != 2 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if r.status(short) != 401 {
		t.Fatal("swept delegation authenticated")
	}
	expired, named := 0, false
	for _, ev := range r.trail() {
		if ev["action"] == store.ActionDelegationExpired && ev["actor"] == "system" {
			expired++
			named = named || strings.HasPrefix(ev["detail"].(string), fmt.Sprintf("id:%d parent:orch child:worker actor_chain:orch>worker expires_at:", shortID))
		}
	}
	if expired != 2 || !named {
		t.Fatalf("%d delegation.expired rows (named: %v)", expired, named)
	}

	// Revoke: worker holds a delegation with delegate in it and hands helper a
	// nested one; the child parks a call; a human revokes the root.
	token, rootID := r.delegate(r.keys["orch"], "worker", 10, "delegate", "list_targets", "ssh_exec")
	nested, _ := r.delegate(token, "helper", 5, "list_targets")
	sid := r.initialize(token)
	if res := callResult(t, mustRPC(r.mcpHarness, token, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "reboot"}})); res["status"] != "pending_approval" {
		t.Fatalf("park: %v", res)
	}
	r.want(r.do("POST", fmt.Sprintf("/api/delegations/%d/revoke", rootID), r.carol, nil, nil), 403) // auditors read, never revoke
	r.want(r.do("POST", "/api/delegations/999999/revoke", r.sam, nil, nil), 404)
	var rev map[string]any
	r.want(r.do("POST", fmt.Sprintf("/api/delegations/%d/revoke", rootID), r.sam, map[string]any{"reason": "task done"}, &rev), 200)
	if rev["below"].(float64) != 1 || rev["parked"].(float64) != 1 {
		t.Fatalf("revoke: %v", rev)
	}
	r.want(r.do("POST", fmt.Sprintf("/api/delegations/%d/revoke", rootID), r.sam, nil, nil), 409)
	if r.status(token) != 401 || r.status(nested) != 401 {
		t.Fatal("a revoked delegation, or one nested under it, still authenticates")
	}
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", adminKey, nil, &queue), 200)
	if len(queue) != 0 || len(r.ssh.Commands()) != 0 {
		t.Fatalf("parked call survived the revocation: %v (host ran %v)", queue, r.ssh.Commands())
	}
	revoked := false
	for _, ev := range r.trail() {
		revoked = revoked || (ev["action"] == store.ActionDelegationRevoked && ev["actor"] == "sam" && strings.Contains(ev["detail"].(string), "below:1 parked:1 reason:\"task done\""))
	}
	if !revoked {
		t.Fatal("no delegation.revoked row under the human")
	}
}

// TestNestedDelegation: a delegated agent may hand on what it holds, the
// chain grows, every agent in it must hold the target, and the depth stops at
// three hops.
func TestNestedDelegation(t *testing.T) {
	r := newDelegationRig(t)
	t1, _ := r.delegate(r.keys["orch"], "worker", 10, "delegate", "list_targets")
	// Wider than what worker holds, or back up the chain: refused.
	if res := r.call(t1, "delegate", map[string]any{"agent": "helper", "minutes": 5, "tools": []string{"ssh_exec"}}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "cannot be delegated") {
		t.Fatalf("wider: %v", res)
	}
	if res := r.call(t1, "delegate", map[string]any{"agent": "orch", "minutes": 5, "tools": []string{"list_targets"}}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "already in its chain") {
		t.Fatalf("cycle: %v", res)
	}
	t2, _ := r.delegate(t1, "helper", 5, "delegate", "list_targets")
	// At three hops delegate cannot be handed on; without it the last hop is fine.
	if res := r.call(t2, "delegate", map[string]any{"agent": "h3", "minutes": 5, "tools": []string{"delegate", "list_targets"}}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "depth limit") {
		t.Fatalf("hand on delegate at the limit: %v", res)
	}
	res := r.call(t2, "delegate", map[string]any{"agent": "h3", "minutes": 5, "tools": []string{"list_targets"}})
	if res["status"] != "executed" || res["result"].(map[string]any)["actor_chain"] != "orch>worker>helper>h3" {
		t.Fatalf("third hop: %v", res)
	}
	t3 := res["result"].(map[string]any)["token"].(string)
	lt := r.call(t3, "list_targets", nil)
	if ts := lt["result"].(map[string]any)["targets"].([]any); len(ts) != 1 || ts[0].(map[string]any)["name"] != "prd" {
		t.Fatalf("h3 targets: %v", lt)
	}
	if d := r.call(t3, "delegate", map[string]any{"agent": "worker", "minutes": 1, "tools": []string{"list_targets"}}); d["status"] != "denied" {
		t.Fatalf("a fourth hop: %v", d)
	}
	// Taking prd from helper (the middle of the chain) hides it from h3.
	var prdGrants []map[string]any
	var targets []map[string]any
	r.want(r.do("GET", "/api/targets", adminKey, nil, &targets), 200)
	for _, tg := range targets {
		if tg["name"] == "prd" {
			r.want(r.do("GET", fmt.Sprintf("/api/targets/%d/grants", int(tg["id"].(float64))), adminKey, nil, &prdGrants), 200)
		}
	}
	for _, g := range prdGrants {
		if g["agent"] == "helper" {
			r.want(r.do("DELETE", fmt.Sprintf("/api/grants/%d", int(g["id"].(float64))), adminKey, nil, nil), 204)
		}
	}
	if ts := r.call(t3, "list_targets", nil)["result"].(map[string]any)["targets"].([]any); len(ts) != 0 {
		t.Fatalf("h3 still sees %v with helper's grant gone", ts)
	}
	// The chain is the RFC 8693 nesting written flat, on every row.
	found := false
	for _, ev := range mustChain(t, r.mcpHarness) {
		found = found || (ev.Actor == "h3" && ev.OnBehalfOf == "olivia" && strings.Contains(ev.Detail, "actor_chain:orch>worker>helper>h3"))
	}
	if !found {
		t.Fatal("no h3 row with the full chain")
	}
}

// TestDelegationWhatIf: evaluate judges a delegation's child as the bearer
// would be judged, and the replay reads the chain back from the rows.
func TestDelegationWhatIf(t *testing.T) {
	r := newDelegationRig(t)
	token, id := r.delegate(r.keys["orch"], "worker", 10, "list_credentials", "list_targets")
	if res := r.call(token, "list_credentials", map[string]any{"target": "prd"}); res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	var v map[string]any
	r.want(r.do("POST", "/api/policy/evaluate", r.carol, map[string]any{"delegation": id, "tool": "list_credentials", "args": map[string]any{"target": "prd"}}, &v), 200)
	if v["effect"] != "allow" || v["rule_id"] != "creds-when-delegated-by-orch" {
		t.Fatalf("evaluate delegated: %v", v)
	}
	r.want(r.do("POST", "/api/policy/evaluate", r.carol, map[string]any{"agent": "worker", "tool": "list_credentials", "args": map[string]any{"target": "prd"}}, &v), 200)
	if v["effect"] != "deny" {
		t.Fatalf("evaluate undelegated: %v", v)
	}
	r.want(r.do("POST", "/api/policy/evaluate", r.carol, map[string]any{"delegation": id, "tool": "ssh_exec", "args": map[string]any{"target": "prd", "command": "id"}}, &v), 200)
	if v["effect"] != "deny" || v["reason"] != broker.ReasonNotDelegated {
		t.Fatalf("evaluate outside the subset: %v", v)
	}
	r.want(r.do("POST", "/api/policy/evaluate", r.carol, map[string]any{"delegation": id, "agent": "helper", "tool": "list_targets"}, nil), 400)
	r.want(r.do("POST", "/api/policy/evaluate", r.carol, map[string]any{"delegation": 999999, "tool": "list_targets"}, nil), 404)

	// A candidate that names another delegator turns the recorded call into a denial.
	candidate := strings.Replace(delegationPolicy, "caller.delegator: orch", "caller.delegator: someone-else", 1)
	var sim struct {
		Changes []map[string]any `json:"changes"`
	}
	r.want(r.do("POST", "/api/policy/simulate", r.carol, map[string]any{"policy": candidate}, &sim), 200)
	if len(sim.Changes) != 1 || sim.Changes[0]["agent"] != "worker" || sim.Changes[0]["tool"] != "list_credentials" {
		t.Fatalf("simulate: %v", sim.Changes)
	}
}
