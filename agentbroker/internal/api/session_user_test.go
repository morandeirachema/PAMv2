package api_test

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 47 — the human behind a session.

// userPolicy reads the session's user three ways: a list of named users, the
// mere presence of one, and (by matching neither) its absence.
const userPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: jit
    tool: request_access
    when: { caller.user: { present: true } }
    effect: allow
  - id: hand-on
    tool: delegate
    effect: allow
  - id: named-users-read
    tool: ssh_exec
    when:
      caller.user: { in: [alice, dana] }
      args.command: uptime
    effect: allow
  - id: a-user-changes-with-a-second-human
    tool: ssh_exec
    when: { caller.user: { present: true } }
    effect: require_approval
    approvers: [sre-oncall]
    reason: "a change"
`

// userRig is one agent, copilot, that several people work through: an issuer
// declared `delegation: user` mints each of them a token for the client
// copilot is bound to. olivia owns copilot; bob, dana and olivia may approve;
// worker is a second agent copilot can delegate to; deployer is bound to a
// workload issuer the ordinary way.
type userRig struct {
	*mcpHarness
	idp, sa               *jwtidtest.Issuer
	ssh                   *sshtest.Server
	rec                   *alert.Recorder
	bob, dana, olivia     string // human tokens
	workerKey             string
	copilotID, web, spare int
}

const copilotClient = "copilot-client"

func newUserRig(t *testing.T) *userRig {
	t.Helper()
	idp, sa := jwtidtest.New(t, "pamvmcp"), jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{
		{Issuer: idp.URL, JWKSURL: idp.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser},
		{Issuer: sa.URL, JWKSURL: sa.JWKSURL(), Audience: "pamvmcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	srv := sshtest.Start(t, "root", "vaulted-pw")
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, userPolicy, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		o.Alerts, o.ApprovalLinks, o.PublicURL, o.ApprovalLinkKey = rec, true, "https://pam.example.test", linkKey
	})
	late.st = h.st
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	r := &userRig{mcpHarness: h, idp: idp, sa: sa, ssh: srv, rec: rec}
	user := func(name string) string {
		var u struct {
			Token string `json:"token"`
		}
		h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "approver", "groups": []string{"sre-oncall"}}, &u), 201)
		return u.Token
	}
	r.bob, r.dana, r.olivia = user("bob"), user("dana"), user("olivia")
	return r
}

// as is a token the identity provider mints the human sub for copilot's client.
func (r *userRig) as(sub string) string {
	return r.idp.Token(r.t, "ES256", jwtidtest.Claims{Sub: sub, Extra: map[string]any{"client_id": copilotClient}})
}

// inventory registers copilot (bound by client), worker (a key) and the two
// targets both are granted.
func (r *userRig) inventory() {
	r.t.Helper()
	var created struct {
		Agent map[string]any `json:"agent"`
		Key   string         `json:"key"`
	}
	r.want(r.do("POST", "/api/agents", adminKey, map[string]any{"name": "copilot", "owner": "olivia", "identity": map[string]any{"issuer": r.idp.URL, "client": copilotClient}}, &created), 201)
	r.copilotID = int(created.Agent["id"].(float64))
	r.want(r.do("POST", "/api/agents", adminKey, map[string]any{"name": "worker", "owner": "olivia"}, &created), 201)
	r.workerKey = created.Key
	target := func(name string) int {
		var tgt map[string]any
		r.want(r.do("POST", "/api/targets", adminKey, map[string]any{"name": name, "host": r.ssh.Host, "port": r.ssh.Port}, &tgt), 201)
		id := int(tgt["id"].(float64))
		r.want(r.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
		return id
	}
	r.web, r.spare = target("web"), target("spare")
	for _, agent := range []string{"copilot", "worker"} {
		r.want(r.do("POST", fmt.Sprintf("/api/targets/%d/grants", r.web), adminKey, map[string]any{"agent": agent}, nil), 201)
	}
}

// trailAfter is the trail rows written under actor after the row with id mark.
func (r *userRig) trailAfter(mark int64, actor string) []store.AuditEvent {
	r.t.Helper()
	evs, err := r.st.ListAudit(r.t.Context(), 5000)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []store.AuditEvent
	for _, ev := range evs {
		if ev.ID > mark && ev.Actor == actor {
			out = append(out, ev)
		}
	}
	return out
}

func (r *userRig) trailMark() int64 {
	r.t.Helper()
	evs, err := r.st.ListAudit(r.t.Context(), 5000)
	if err != nil {
		r.t.Fatal(err)
	}
	var max int64
	for _, ev := range evs {
		max = max64(max, ev.ID)
	}
	return max
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// TestAgentBoundByClient: under an issuer declared `delegation: user` an agent
// is registered by the client its tokens are issued to and by nothing else,
// under any other issuer by a subject and by nothing else; a token reaches
// the agent only through the claim its issuer's kind names; and nothing a
// token's subject says can stand in for a client.
func TestAgentBoundByClient(t *testing.T) {
	r := newUserRig(t)
	const sub = "system:serviceaccount:agents:deployer"
	bind := func(name string, identity map[string]any) int {
		return r.do("POST", "/api/agents", adminKey, map[string]any{"name": name, "owner": "olivia", "identity": identity}, nil).StatusCode
	}
	for why, identity := range map[string]map[string]any{
		"a subject under a user issuer":        {"issuer": r.idp.URL, "subject": "alice"},
		"neither under a user issuer":          {"issuer": r.idp.URL},
		"both under a user issuer":             {"issuer": r.idp.URL, "client": copilotClient, "subject": "alice"},
		"a client under a workload issuer":     {"issuer": r.sa.URL, "client": copilotClient},
		"both under a workload issuer":         {"issuer": r.sa.URL, "subject": sub, "client": copilotClient},
		"neither under a workload issuer":      {"issuer": r.sa.URL},
		"an issuer that is not configured":     {"issuer": "https://stranger.example", "client": copilotClient},
		"a client longer than a binding holds": {"issuer": r.idp.URL, "client": strings.Repeat("c", 2000)},
	} {
		if code := bind("refused", identity); code != 400 {
			t.Fatalf("%s: %d, want 400", why, code)
		}
	}
	r.inventory()
	if code := bind("deployer", map[string]any{"issuer": r.sa.URL, "subject": sub}); code != 201 {
		t.Fatalf("a workload binding: %d", code)
	}
	if code := bind("copilot-twin", map[string]any{"issuer": r.idp.URL, "client": copilotClient}); code != 409 {
		t.Fatalf("a second agent on the same client: %d, want 409", code)
	}
	// The registration row says which claim the binding is compared with.
	if n := countTrail(t, r.st, "admin", "agent.create", `agent:copilot owner:olivia`); n != 1 {
		t.Fatalf("%d agent.create rows for copilot", n)
	}
	evs, _ := r.st.ListAudit(t.Context(), 5000)
	for _, ev := range evs {
		switch {
		case ev.Action == "agent.create" && strings.Contains(ev.Detail, "agent:copilot ") && !strings.Contains(ev.Detail, `identity:jwt issuer:"`+r.idp.URL+`" client:"`+copilotClient+`"`):
			t.Fatalf("copilot's row: %s", ev.Detail)
		case ev.Action == "agent.create" && strings.Contains(ev.Detail, "agent:deployer ") && !strings.Contains(ev.Detail, `subject:"`+sub+`"`):
			t.Fatalf("deployer's row: %s", ev.Detail)
		}
	}

	status := func(bearer string) int {
		resp, _ := r.rpc(bearer, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
		return resp.StatusCode
	}
	idp := func(sub string, extra map[string]any) string {
		return r.idp.Token(t, "ES256", jwtidtest.Claims{Sub: sub, Extra: extra})
	}
	for why, c := range map[string]struct {
		bearer string
		want   int
	}{
		"a human's token for copilot's client":                    {r.as("alice"), 200},
		"the same through azp":                                    {idp("alice", map[string]any{"azp": copilotClient}), 200},
		"the same after a token exchange":                         {idp("alice", map[string]any{"client_id": "web-frontend", "act": map[string]any{"sub": copilotClient}}), 200},
		"copilot's own token, nobody behind it":                   {idp(copilotClient, map[string]any{"client_id": copilotClient}), 200},
		"a human's token for a client no agent is bound to":       {idp("alice", map[string]any{"client_id": "some-other-client"}), 401},
		"a human whose subject spells copilot's client":           {idp(copilotClient, map[string]any{"client_id": "some-other-client"}), 401},
		"a human whose subject spells a workload's":               {idp(sub, map[string]any{"client_id": "some-other-client"}), 401},
		"a token that names no client":                            {idp("alice", nil), 401},
		"an actor no agent is bound to, whatever the client says": {idp("alice", map[string]any{"client_id": copilotClient, "act": map[string]any{"sub": "web-frontend"}}), 401},
		"a workload's own token":                                  {r.sa.Token(t, "EdDSA", jwtidtest.Claims{Sub: sub}), 200},
		"a workload token whose subject spells copilot's client":  {r.sa.Token(t, "EdDSA", jwtidtest.Claims{Sub: copilotClient}), 401},
		"a workload token that claims copilot's client":           {r.sa.Token(t, "EdDSA", jwtidtest.Claims{Sub: "stranger", Extra: map[string]any{"client_id": copilotClient}}), 401},
	} {
		if got := status(c.bearer); got != c.want {
			t.Errorf("%s: %d, want %d", why, got, c.want)
		}
	}
}

// TestTheHumanBehindASession: three people work through one agent. Policy
// tells them apart and from the agent acting alone; every row of a call says
// for whom it was made; one person's session and resume token are useless
// under another's token; the human a call was made for cannot approve it; a
// delegation carries the user to the child; a what-if and a replay judge the
// user the record holds; and nothing an agent declares becomes a user.
func TestTheHumanBehindASession(t *testing.T) {
	r := newUserRig(t)
	r.inventory()
	alice, dana, erin := r.as("alice"), r.as("dana"), r.as("erin")
	own := r.idp.Token(t, "ES256", jwtidtest.Claims{Sub: copilotClient, Extra: map[string]any{"client_id": copilotClient}})
	uptime := map[string]any{"target": "web", "command": "uptime"}
	restart := map[string]any{"target": "web", "command": "systemctl restart nginx"}
	tool := func(bearer, sid, name string, args map[string]any) map[string]any {
		t.Helper()
		return callResult(t, mustRPC(r.mcpHarness, bearer, sid, "tools/call", map[string]any{"name": name, "arguments": args}))
	}

	// Policy: a named user reads; any user may ask for a change, which a
	// second human decides; the agent with nobody behind it matches neither
	// rule, because a value operator and `present: true` both need a user.
	aliceSID, erinSID, ownSID := r.initialize(alice), r.initialize(erin), r.initialize(own)
	mark := r.trailMark()
	read := tool(alice, aliceSID, "ssh_exec", uptime)
	if read["status"] != "executed" || read["rule_id"] != "named-users-read" {
		t.Fatalf("alice reads: %v", read)
	}
	if res := tool(erin, erinSID, "ssh_exec", uptime); res["status"] != "pending_approval" || res["rule_id"] != "a-user-changes-with-a-second-human" {
		t.Fatalf("erin, who is not named: %v", res)
	}
	alone := tool(own, ownSID, "ssh_exec", uptime)
	if alone["status"] != "denied" || alone["rule_id"] != nil {
		t.Fatalf("the agent on its own: %v", alone)
	}
	// A tool that writes a row of its own, inside the call.
	if res := tool(alice, aliceSID, "request_access", map[string]any{"target": "spare", "minutes": 5, "justification": "follow-up"}); res["status"] != "executed" {
		t.Fatalf("request_access: %v", res)
	}

	// The record. Every chain row of alice's session says user:"alice", and so
	// does every trail row written under the agent while it was served: the
	// broker's and the tool's. The agent's own session says nothing.
	const forAlice = ` user:"alice"`
	for _, ev := range mustChain(t, r.mcpHarness) {
		f := broker.ParseFields(ev.Detail)
		switch ev.SessionID {
		case aliceSID:
			if f["user"] != "alice" || !strings.Contains(ev.Detail, forAlice) {
				t.Fatalf("a chain row of alice's session: %+v", ev)
			}
		case erinSID:
			if f["user"] != "erin" {
				t.Fatalf("a chain row of erin's session: %+v", ev)
			}
		case ownSID:
			if _, has := f["user"]; has || strings.Contains(ev.Detail, "user:") {
				t.Fatalf("a chain row of the agent's own session names a user: %+v", ev)
			}
		}
	}
	seen := map[string]int{}
	for _, ev := range r.trailAfter(mark, "copilot") {
		who := broker.ParseFields(ev.Detail)["user"]
		switch {
		case strings.Contains(ev.Detail, "session:\""+ownSID+"\""):
			who = "own:" + who
		case who == "":
			t.Fatalf("a trail row under copilot names no user: %+v", ev)
		}
		seen[ev.Action+" "+who]++
	}
	for _, want := range []string{
		broker.ActionToolCallExecuted + " alice", store.ActionGrantJITIssued + " alice",
		broker.ActionToolCallPending + " erin", broker.ActionToolCallDenied + " own:",
	} {
		if seen[want] == 0 {
			t.Fatalf("no trail row %q; rows under copilot: %v", want, seen)
		}
	}

	// A run is one agent's session for one human, and shows it.
	var run map[string]any
	r.want(r.do("GET", "/api/runs/"+aliceSID, adminKey, nil, &run), 200)
	if run["agent"] != "copilot" || run["owner"] != "olivia" || run["user"] != "alice" {
		t.Fatalf("alice's run: agent %v owner %v user %v", run["agent"], run["owner"], run["user"])
	}
	var ownRun map[string]any
	r.want(r.do("GET", "/api/runs/"+ownSID, adminKey, nil, &ownRun), 200)
	if _, has := ownRun["user"]; has || ownRun["agent"] != "copilot" {
		t.Fatalf("the agent's own run: %v", ownRun)
	}

	// One person's session is not another's, though the agent is the same...
	resp, _ := r.rpc(erin, aliceSID, "", "tools/list", nil)
	r.want(resp, 404)
	resp, _ = r.rpc(own, aliceSID, "", "tools/list", nil)
	r.want(resp, 404)
	// ...and nor is a resume token. dana asks for a change; alice, holding the
	// token, collects nothing and spends nothing.
	danaSID := r.initialize(dana)
	parked := tool(dana, danaSID, "ssh_exec", restart)
	if parked["status"] != "pending_approval" {
		t.Fatalf("dana's change: %v", parked)
	}
	callID, token := parked["call_id"].(string), parked["resume_token"].(string)
	for who, c := range map[string][2]string{"alice": {alice, aliceSID}, "the agent alone": {own, ownSID}} {
		if res := tool(c[0], c[1], "collect_result", map[string]any{"resume_token": token}); res["isError"] != true || res["call_id"] != "" {
			t.Fatalf("%s collected dana's call: %v", who, res)
		}
		if res := tool(c[0], c[1], "withdraw_call", map[string]any{"resume_token": token}); res["isError"] != true {
			t.Fatalf("%s withdrew dana's call: %v", who, res)
		}
	}

	// The approver sees for whom the call was made, on the card and in the
	// queue, and the decision links went to neither the owner nor that human.
	var card *alert.Approval
	for card == nil {
		select {
		case ev := <-r.rec.Events:
			if ev.Approval != nil && ev.Approval.CallID == callID {
				card = ev.Approval
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no card for dana's call")
		}
	}
	if card.ForUser != "dana" || card.Owner != "olivia" || len(card.Approvers) != 1 || card.Approvers[0].User != "bob" {
		t.Fatalf("the card: for %q, owner %q, links for %+v", card.ForUser, card.Owner, card.Approvers)
	}
	// So does the page the link opens, as a page and as JSON (gap G58): the
	// link is what the card is for, and it must not say less than the card.
	link, _ := url.Parse(card.Approvers[0].URL)
	if code, page := hit(t, r.srv.URL, "GET", link.RequestURI(), nil, nil, ""); code != 200 || !strings.Contains(page, "<dt>For user</dt><dd>dana</dd>") || !strings.Contains(page, "<dt>Owner</dt><dd>olivia</dd>") {
		t.Fatalf("the link's page: %d %s", code, page)
	}
	if code, body := hit(t, r.srv.URL, "GET", link.RequestURI(), nil, nil, "application/json"); code != 200 || !strings.Contains(body, `"user":"dana"`) {
		t.Fatalf("the link's page as JSON: %d %s", code, body)
	}
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", r.bob, nil, &queue), 200)
	var queued map[string]any
	for _, q := range queue {
		if q["call_id"] == callID {
			queued = q
		}
	}
	if queued == nil || queued["user"] != "dana" || queued["owner"] != "olivia" || queued["agent"] != "copilot" {
		t.Fatalf("the queue: %v", queue)
	}
	// Four eyes: the owner, and the human who asked through the agent.
	var refusal map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.olivia, nil, nil), 403)
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.dana, nil, &refusal), 403)
	if !strings.Contains(fmt.Sprint(refusal["error"]), "nor may the user it was made for") {
		t.Fatalf("dana was told: %v", refusal)
	}
	if n := len(r.ssh.Commands()); n != 1 {
		t.Fatalf("the host ran %d commands before a second human decided", n)
	}
	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.bob, map[string]any{"reason": "change window"}, &decided), 200)
	if decided["status"] != "executed" || decided["agent"] != "copilot" || decided["user"] != "dana" {
		t.Fatalf("decided: %v", decided)
	}
	if res := tool(dana, r.initialize(dana), "collect_result", map[string]any{"resume_token": token}); res["status"] != "executed" || res["user"] != nil {
		t.Fatalf("dana collects, from a new session of hers: %v", res)
	}
	// Every row of the call, the two refusals and the decision included, says
	// for whom; so does the approver's own row in the trail.
	rows := chainOf(t, r.mcpHarness, callID)
	want := strings.Join([]string{broker.ActionToolCallPending, broker.ActionApprovalRefused, broker.ActionApprovalRefused, broker.ActionApprovalGranted,
		broker.ActionToolCallRequested, broker.ActionToolCallExecuted, broker.ActionToolCallResumed}, " ")
	if got := actionsOf(rows); got != want {
		t.Fatalf("rows of dana's call:\n got %s\nwant %s", got, want)
	}
	for _, ev := range rows {
		if broker.ParseFields(ev.Detail)["user"] != "dana" {
			t.Fatalf("a row of dana's call does not say so: %+v", ev)
		}
	}
	if n := countTrail(t, r.st, "bob", broker.ActionApprovalGranted, `agent:"copilot" status:executed user:"dana"`); n != 1 {
		t.Fatalf("%d approval rows naming dana, want 1", n)
	}

	// A delegation carries the root session's user: the child reads as alice's,
	// in policy and in the record, and it cannot be told otherwise.
	del := tool(alice, aliceSID, "delegate", map[string]any{"agent": "worker", "minutes": 4, "tools": []string{"ssh_exec"}})
	if del["status"] != "executed" {
		t.Fatalf("delegate: %v", del)
	}
	child := del["result"].(map[string]any)["token"].(string)
	childRead := call(r.mcpHarness, child, "ssh_exec", uptime)
	if childRead["status"] != "executed" || childRead["rule_id"] != "named-users-read" {
		t.Fatalf("the child, for alice: %v", childRead)
	}
	last := chainOf(t, r.mcpHarness, childRead["call_id"].(string))
	if f := broker.ParseFields(last[len(last)-1].Detail); f["user"] != "alice" || f["actor_chain"] != "copilot>worker" || last[len(last)-1].Actor != "worker" {
		t.Fatalf("the child's row: %+v", last[len(last)-1])
	}
	var dels []map[string]any
	r.want(r.do("GET", "/api/delegations", adminKey, nil, &dels), 200)
	if len(dels) != 1 || dels[0]["session_user"] != "alice" || dels[0]["child"] != "worker" {
		t.Fatalf("delegations: %v", dels)
	}
	if n := countTrail(t, r.st, "copilot", store.ActionDelegationIssued, forAlice); n != 1 {
		t.Fatalf("%d delegation.issued rows naming alice, want 1", n)
	}
	// worker with its own key is nobody's: the user is the delegation's, not the agent's.
	if res := call(r.mcpHarness, r.workerKey, "ssh_exec", uptime); res["status"] != "denied" {
		t.Fatalf("worker on its own: %v", res)
	}
	// The agent with nobody behind it delegates nobody.
	if d := tool(own, ownSID, "delegate", map[string]any{"agent": "worker", "minutes": 4, "tools": []string{"ssh_exec"}}); d["status"] != "executed" {
		t.Fatalf("delegate without a user: %v", d)
	} else if res := call(r.mcpHarness, d["result"].(map[string]any)["token"].(string), "ssh_exec", uptime); res["status"] != "denied" {
		t.Fatalf("a child of the agent on its own: %v", res)
	}

	// A what-if judges the user it is given, and none when it is given none.
	evaluate := func(body map[string]any) (int, map[string]any) {
		var v map[string]any
		resp := r.do("POST", "/api/policy/evaluate", adminKey, body, &v)
		return resp.StatusCode, v
	}
	ask := map[string]any{"agent": "copilot", "tool": "ssh_exec", "args": uptime}
	for user, effect := range map[string]string{"alice": "allow", "erin": "require_approval", "": "deny"} {
		ask["user"] = user
		if code, v := evaluate(ask); code != 200 || v["effect"] != effect {
			t.Fatalf("evaluate as %q: %d %v, want %s", user, code, v, effect)
		}
	}
	ask["user"] = strings.Repeat("u", jwtid.MaxUserLen+1)
	if code, _ := evaluate(ask); code != 400 {
		t.Fatalf("an oversized user: %d", code)
	}
	delID := int(dels[0]["id"].(float64))
	if code, v := evaluate(map[string]any{"delegation": delID, "tool": "ssh_exec", "args": uptime}); code != 200 || v["effect"] != "allow" {
		t.Fatalf("evaluate the delegation: %d %v", code, v)
	}
	if code, _ := evaluate(map[string]any{"delegation": delID, "tool": "ssh_exec", "args": uptime, "user": "mallory"}); code != 400 {
		t.Fatalf("a delegation judged for another user: %d", code)
	}
	// A replay reads the user off each row: a policy that stops naming alice
	// changes her calls and her delegate's, and nobody else's.
	candidate := strings.Replace(userPolicy, "in: [alice, dana]", "in: [dana]", 1)
	var sim struct {
		Changed int `json:"changed"`
		Changes []struct {
			CallID string `json:"call_id"`
			Agent  string `json:"agent"`
			From   struct {
				Effect string `json:"effect"`
			} `json:"from"`
			To struct {
				Effect string `json:"effect"`
			} `json:"to"`
		} `json:"changes"`
	}
	r.want(r.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": candidate}, &sim), 200)
	changed := map[string]string{}
	for _, c := range sim.Changes {
		changed[c.CallID] = c.Agent + " " + c.From.Effect + ">" + c.To.Effect
	}
	if sim.Changed != 2 || changed[read["call_id"].(string)] != "copilot allow>require_approval" || changed[childRead["call_id"].(string)] != "worker allow>require_approval" {
		t.Fatalf("the replay changed %d calls: %v", sim.Changed, changed)
	}
}

// TestAnAgentCannotDeclareAUser: the only user is the one a verified token
// names. A static-key agent that writes `user:"…"` into the one string of its
// own that reaches every row gets a quoted client name and no user, in the
// row, in the run, and in what policy saw.
func TestAnAgentCannotDeclareAUser(t *testing.T) {
	r := newUserRig(t)
	r.inventory()
	r.want(r.do("POST", fmt.Sprintf("/api/targets/%d/grants", r.web), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	resp, _ := r.rpc(r.botKey, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": `x" user:"alice`, "version": `1 user:"alice"`}})
	r.want(resp, 200)
	sid := resp.Header.Get("Mcp-Session-Id")
	res := callResult(t, mustRPC(r.mcpHarness, r.botKey, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "web", "command": "uptime"}}))
	if res["status"] != "denied" || res["rule_id"] != nil {
		t.Fatalf("a key agent claiming to be alice's: %v", res)
	}
	rows := chainOf(t, r.mcpHarness, res["call_id"].(string))
	if len(rows) != 1 {
		t.Fatalf("rows: %+v", rows)
	}
	f := broker.ParseFields(rows[0].Detail)
	if _, has := f["user"]; has || !strings.Contains(f["client"], "alice") {
		t.Fatalf("the row reads user %q, client %q: %s", f["user"], f["client"], rows[0].Detail)
	}
	var run map[string]any
	r.want(r.do("GET", "/api/runs/"+sid, adminKey, nil, &run), 200)
	if _, has := run["user"]; has {
		t.Fatalf("the run names a user the agent made up: %v", run["user"])
	}
	for _, ev := range r.trailAfter(0, "bot") {
		if _, has := broker.ParseFields(ev.Detail)["user"]; has {
			t.Fatalf("a trail row names a user the agent made up: %+v", ev)
		}
	}
}
