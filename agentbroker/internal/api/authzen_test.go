package api_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/authzen"
	"github.com/morandeirachema/pamv2/agentbroker/internal/authzen/authzentest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 68 — an external decision point.

const pdpToken = "the-bearer-pamvmcp-presents-to-the-decision-point"

// pdpRig is signinRig's world with an AuthZEN decision point beside
// PAMvMCP's own policy: dana and alice may read (`uptime`) through copilot,
// anything else they ask for needs a second human, and a call made for
// nobody is denied.
type pdpRig struct {
	*signinRig
	pdp *authzentest.PDP
}

func newPDPRig(t *testing.T, sendArgs bool) *pdpRig {
	t.Helper()
	r := &pdpRig{signinRig: newSigninRigOf(t, phonePolicy, &jwtid.SignIn{}, nil), pdp: authzentest.Start(t, pdpToken)}
	f := t.TempDir() + "/pdp-token"
	if err := os.WriteFile(f, []byte(pdpToken), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := authzen.New(authzen.Config{URL: r.pdp.URL, TokenFile: f})
	if err != nil {
		t.Fatal(err)
	}
	r.broker.WithDecisionPoint(c, sendArgs)
	return r
}

func (r *pdpRig) run(sub, command string) map[string]any {
	r.t.Helper()
	return call(r.mcpHarness, r.session(sub), "ssh_exec", map[string]any{"target": "web", "command": command})
}

// denyTool makes the decision point deny one tool and permit the rest.
func (r *pdpRig) denyTool(tool string, reason any) {
	r.pdp.Decide(func(q authzen.Request) (bool, any) {
		if q.Resource.ID == tool {
			return false, reason
		}
		return true, nil
	})
}

// TestTheDecisionPointIsAskedToo: a call policy allows is put to the
// decision point as the AuthZEN MCP binding shapes a tools/call, and runs
// when it permits, with the answer on the call's chain rows. Its denial
// refuses the call, and what it said for an administrator reaches the trail
// and never the agent. It is not asked about a call policy denies, so it
// can allow nothing policy does not.
func TestTheDecisionPointIsAskedToo(t *testing.T) {
	r := newPDPRig(t, false)
	res := r.run("dana", "uptime")
	if res["status"] != "executed" || len(r.ssh.Commands()) != 1 {
		t.Fatalf("a call both permit: %v", res)
	}
	asked := r.pdp.Asked()
	if len(asked) != 1 {
		t.Fatalf("the decision point was asked %d questions", len(asked))
	}
	q := asked[0]
	own, _ := q.Context["pamvmcp"].(map[string]any)
	if q.Subject.Type != "identity" || q.Subject.ID != "dana" || q.Subject.Properties["kind"] != "user" || q.Subject.Properties["issuer"] != r.idp.URL ||
		q.Action.Name != "tools/call" || q.Resource.Type != "tool" || q.Resource.ID != "ssh_exec" || q.Context["agent"] != "copilot" ||
		own["owner"] != "olivia" || own["rule"] != "named-users-read" || own["effect"] != "allow" || own["run"] != res["session_id"] || len(q.RequestID) != 32 {
		t.Fatalf("the question: %+v", q)
	}
	// What the call carries is not sent unless the operator says so.
	if _, sent := q.Context["arguments"]; sent || strings.Contains(fmt.Sprint(q), "uptime") {
		t.Fatalf("the arguments were sent: %+v", q)
	}
	callID := res["call_id"].(string)
	mark := fmt.Sprintf(`rule:"named-users-read" pdp:permit pdp_request:"%s"`, q.RequestID)
	if n := countRows(t, r.mcpHarness, broker.ActionToolCallRequested, mark); n != 1 || countRows(t, r.mcpHarness, broker.ActionToolCallExecuted, mark) != 1 {
		t.Fatalf("the permit is on %d requested rows of call %s", n, callID)
	}

	// Its denial refuses what policy allows.
	r.denyTool("ssh_exec", map[string]any{"403": "policy C076E82F: no shells on Fridays"})
	res = r.run("dana", "uptime")
	if res["status"] != "denied" || res["reason"] != broker.ReasonDecisionPoint || len(r.ssh.Commands()) != 1 {
		t.Fatalf("a call the decision point denies: %v", res)
	}
	if strings.Contains(fmt.Sprint(res), "C076E82F") {
		t.Fatalf("the agent reads the decision point's reason for an administrator: %v", res)
	}
	q = r.pdp.Asked()[1]
	denied := fmt.Sprintf(`rule:"named-users-read" pdp:deny pdp_request:"%s" reason:"%s"`, q.RequestID, broker.ReasonDecisionPoint)
	if n := countRows(t, r.mcpHarness, broker.ActionToolCallDenied, denied); n != 1 {
		t.Fatalf("%d denied rows carry the decision point's answer", n)
	}
	if n := countTrail(t, r.st, "copilot", store.ActionDecisionPointDenied, fmt.Sprintf(`call:%s`, res["call_id"])); n != 1 ||
		countTrail(t, r.st, "copilot", store.ActionDecisionPointDenied, fmt.Sprintf(`request:"%s" reason:"{\"403\":\"policy C076E82F: no shells on Fridays\"}" user:"dana"`, q.RequestID)) != 1 {
		t.Fatalf("%d rows for the denial", n)
	}

	// It is not asked about what policy denies, and so allows none of it:
	// a call made for nobody, and a tool no rule names.
	r.pdp.Decide(nil)
	before := len(r.pdp.Asked())
	own2 := r.idp.Token(t, "ES256", jwtidtest.Claims{Sub: copilotClient, Extra: map[string]any{"client_id": copilotClient}})
	if res := call(r.mcpHarness, own2, "ssh_exec", map[string]any{"target": "web", "command": "uptime"}); res["status"] != "denied" {
		t.Fatalf("a call policy denies, with a decision point that permits everything: %v", res)
	}
	if res := call(r.mcpHarness, r.session("dana"), "list_credentials", map[string]any{"target": "web"}); res["status"] != "denied" {
		t.Fatalf("a tool no rule names: %v", res)
	}
	if n := len(r.pdp.Asked()); n != before || len(r.ssh.Commands()) != 1 {
		t.Fatalf("the decision point was asked %d questions about calls policy denies", n-before)
	}
	// The agent on its own is the subject of its own calls.
	if res := call(r.mcpHarness, own2, "list_targets", nil); res["status"] != "executed" {
		t.Fatalf("the agent's own call: %v", res)
	}
	q = r.pdp.Asked()[before]
	if q.Subject.ID != "copilot" || q.Subject.Properties["kind"] != "agent" || q.Resource.ID != "list_targets" || q.Context["agent"] != "copilot" {
		t.Fatalf("the question of an agent's own call: %+v", q)
	}
	// A what-if judges the record by PAMvMCP's own policy: nobody is asked.
	before = len(r.pdp.Asked())
	r.want(r.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": userPolicy}, nil), 200)
	if n := len(r.pdp.Asked()); n != before {
		t.Fatalf("a what-if asked the decision point %d questions", n-before)
	}
}

// TestTheDecisionPointAndApprovals: its permit leaves an approval still to
// be had; its denial spares the approvers; and it is asked again when an
// approved call is about to run, where its denial then wins over the
// approval.
func TestTheDecisionPointAndApprovals(t *testing.T) {
	r := newPDPRig(t, false)
	parked := r.run("dana", "systemctl restart nginx")
	if parked["status"] != "pending_approval" || len(r.ssh.Commands()) != 0 {
		t.Fatalf("a permit made an approval unnecessary: %v", parked)
	}
	if q := r.pdp.Asked()[0]; q.Context["pamvmcp"].(map[string]any)["effect"] != "require_approval" {
		t.Fatalf("the question at parking: %+v", q)
	}
	// Approved, and permitted again: it runs, and the row that commits it
	// carries the second answer.
	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+parked["call_id"].(string)+"/approve", r.keys["bob"], nil, &decided), 200)
	asked := r.pdp.Asked()
	if decided["status"] != "executed" || len(r.ssh.Commands()) != 1 || len(asked) != 2 {
		t.Fatalf("approved and permitted: %v, %d questions", decided, len(asked))
	}
	if n := countRows(t, r.mcpHarness, broker.ActionToolCallRequested, fmt.Sprintf(`pdp:permit pdp_request:"%s" approver:"bob"`, asked[1].RequestID)); n != 1 {
		t.Fatalf("%d requested rows carry the answer at the approval", n)
	}
	// Approved, and denied by then: the approval stands on record and the
	// call does not run.
	parked = r.run("dana", "systemctl restart nginx")
	r.denyTool("ssh_exec", "frozen for the release")
	r.want(r.do("POST", "/api/approvals/"+parked["call_id"].(string)+"/approve", r.keys["bob"], nil, &decided), 200)
	if decided["status"] != "denied" || !strings.Contains(fmt.Sprint(decided["reason"]), "asked again at the approval, denies this call: "+broker.ReasonDecisionPoint) || len(r.ssh.Commands()) != 1 {
		t.Fatalf("approved, then denied by the decision point: %v", decided)
	}
	if n := countRows(t, r.mcpHarness, broker.ActionToolCallDenied, fmt.Sprintf(`call:%s`, parked["call_id"])); n != 1 ||
		countRows(t, r.mcpHarness, broker.ActionToolCallDenied, "pdp:deny pdp_request:") != 1 {
		t.Fatalf("%d denied rows for the approved call", n)
	}
	// Denied at parking: no human is asked.
	if res := r.run("dana", "systemctl restart nginx"); res["status"] != "denied" || res["reason"] != broker.ReasonDecisionPoint {
		t.Fatalf("denied before parking: %v", res)
	}
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", r.keys["bob"], nil, &queue), 200)
	if len(queue) != 0 {
		t.Fatalf("%d calls wait for a human after a denial", len(queue))
	}
	// A plan: the plan and each of its steps are asked, and a step the
	// decision point denies refuses the plan.
	before := len(r.pdp.Asked())
	plan := planOf("restart the web tier", 10, planStep("ssh_exec", map[string]any{"target": "web", "command": "systemctl restart nginx"}))
	res := call(r.mcpHarness, r.session("dana"), "request_plan", plan)
	if res["status"] != "denied" || !strings.Contains(fmt.Sprint(res["reason"]), broker.ReasonDecisionPoint) {
		t.Fatalf("a plan with a step the decision point denies: %v", res)
	}
	if qs := r.pdp.Asked()[before:]; len(qs) != 2 || qs[0].Resource.ID != "request_plan" || qs[1].Resource.ID != "ssh_exec" {
		t.Fatalf("the questions of a plan: %+v", qs)
	}
}

// TestNoAnswerRefuses: a decision point that cannot be reached, does not
// know PAMvMCP, fails, or answers something that is no decision, refuses the
// call: nothing runs, the record says why, and a human hears of it once.
func TestNoAnswerRefuses(t *testing.T) {
	r := newPDPRig(t, false)
	refused := func(name string) {
		t.Helper()
		before := len(r.ssh.Commands())
		res := r.run("dana", "uptime")
		if res["status"] != "failed" || res["reason"] != "the external decision point could not be asked; call refused" || len(r.ssh.Commands()) != before {
			t.Fatalf("%s: %v", name, res)
		}
		if n := countRows(t, r.mcpHarness, broker.ActionToolCallRequested, fmt.Sprintf("call:%s", res["call_id"])); n != 0 {
			t.Fatalf("%s: the call was committed to run", name)
		}
		if n := countTrail(t, r.st, "copilot", store.ActionDecisionPointUnreachable, fmt.Sprintf("call:%s", res["call_id"])); n != 1 {
			t.Fatalf("%s: %d rows say the decision point gave no answer", name, n)
		}
	}
	r.pdp.AnswerRaw(500, `{"decision":true}`)
	refused("a server error that says yes")
	r.pdp.AnswerRaw(200, `{"decision":"true"}`)
	refused("a decision in text")
	r.pdp.AnswerRaw(200, `{}`)
	refused("no decision")
	r.pdp.AnswerRaw(0, "")
	r.pdp.EchoRequestID("another-request")
	refused("an answer to another request")
	r.pdp.EchoRequestID("")
	r.pdp.Token = "a-bearer-pamvmcp-does-not-hold"
	refused("a decision point that does not know PAMvMCP")
	r.pdp.Token = pdpToken
	// An approval does not outlive the silence either.
	parked := r.run("dana", "systemctl restart nginx")
	if parked["status"] != "pending_approval" {
		t.Fatalf("with the decision point back: %v", parked)
	}
	r.pdp.Stop()
	refused("a decision point that is down")
	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+parked["call_id"].(string)+"/approve", r.keys["bob"], nil, &decided), 200)
	if decided["status"] != "failed" || !strings.Contains(fmt.Sprint(decided["reason"]), "the external decision point gave no answer") || len(r.ssh.Commands()) != 0 {
		t.Fatalf("an approved call with the decision point down: %v", decided)
	}
	// Seven refusals within the minute: one alert.
	alerts := 0
	for len(r.rec.Events) > 0 {
		if ev := <-r.rec.Events; ev.Type == store.ActionDecisionPointUnreachable {
			alerts++
		}
	}
	if alerts != 1 {
		t.Fatalf("%d alerts for a decision point that gives no answer", alerts)
	}
	// The error on record names neither the bearer nor more than it must.
	evs, _ := r.st.ListAudit(t.Context(), 5000)
	for _, e := range evs {
		if e.Action == store.ActionDecisionPointUnreachable && strings.Contains(e.Detail, pdpToken) {
			t.Fatalf("the bearer is on the trail: %s", e.Detail)
		}
	}
}

// TestArgumentsToTheDecisionPoint: sent only when the operator says so, and
// then as they were judged.
func TestArgumentsToTheDecisionPoint(t *testing.T) {
	r := newPDPRig(t, true)
	if res := r.run("dana", "uptime"); res["status"] != "executed" {
		t.Fatalf("the call: %v", res)
	}
	args, _ := r.pdp.Asked()[0].Context["arguments"].(map[string]any)
	if len(args) != 2 || args["target"] != "web" || args["command"] != "uptime" {
		t.Fatalf("the arguments as sent: %+v", r.pdp.Asked()[0].Context)
	}
	// A decision point that judges by them.
	r.pdp.Decide(func(q authzen.Request) (bool, any) {
		a, _ := q.Context["arguments"].(map[string]any)
		return a["command"] == "uptime", nil
	})
	if res := r.run("dana", "systemctl restart nginx"); res["status"] != "denied" {
		t.Fatalf("a call the decision point denies by its arguments: %v", res)
	}
	if res := call(r.mcpHarness, r.session("dana"), "list_targets", nil); res["status"] != "denied" {
		t.Fatalf("a call with no arguments: %v", res)
	}
	if a, sent := r.pdp.Asked()[2].Context["arguments"].(map[string]any); !sent || len(a) != 0 {
		t.Fatalf("no arguments are sent as an empty object: %+v", r.pdp.Asked()[2].Context)
	}
}

// TestAnOutageIsNotTheAgentsRisk (gap G75): a call that could not be judged,
// because the external decision point gave no answer, is an operator's stop
// and not something the agent did. It is recorded as stopped, no risk score
// counts it, and an outage of the decision point suspends nobody; the
// decision point's own denials still count, as policy's do.
func TestAnOutageIsNotTheAgentsRisk(t *testing.T) {
	r := &pdpRig{signinRig: newSigninRigOf(t, phonePolicy, &jwtid.SignIn{}, func(o *api.Options) { o.RiskSuspendAt = 4 }), pdp: authzentest.Start(t, "")}
	c, err := authzen.New(authzen.Config{URL: r.pdp.URL})
	if err != nil {
		t.Fatal(err)
	}
	r.broker.WithDecisionPoint(c, false)
	active := func() bool {
		k, err := r.st.GetAgentKeyByName(t.Context(), "copilot")
		if err != nil {
			t.Fatal(err)
		}
		return !k.Disabled
	}
	// An approved call is waiting when the decision point goes away.
	parked := r.run("dana", "systemctl restart nginx")
	r.pdp.AnswerRaw(503, "down for maintenance")
	for i := range 8 {
		if res := r.run("dana", "uptime"); res["status"] != "failed" {
			t.Fatalf("call %d with the decision point down: %v", i, res)
		}
	}
	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+parked["call_id"].(string)+"/approve", r.keys["bob"], nil, &decided), 200)
	// The human who approved reads what the record says; the agent, what an
	// agent is told.
	if decided["status"] != "failed" || !strings.Contains(fmt.Sprint(decided["reason"]), "the external decision point gave no answer") {
		t.Fatalf("an approved call with the decision point down: %v", decided)
	}
	if res := call(r.mcpHarness, r.session("dana"), "collect_result", map[string]any{"resume_token": parked["resume_token"]}); res["status"] != "failed" ||
		!strings.Contains(fmt.Sprint(res["reason"]), "asked again at the approval, could not be: the external decision point could not be asked") {
		t.Fatalf("what the agent collects: %v", res)
	}
	if !active() {
		t.Fatal("an outage of the decision point suspended the agent")
	}
	if n := countRows(t, r.mcpHarness, broker.ActionToolCallFailed, ""); n != 0 || countRows(t, r.mcpHarness, broker.ActionToolCallDenied, "") != 0 {
		t.Fatalf("%d calls nobody could judge are recorded as the agent's failures", n)
	}
	if n := countRows(t, r.mcpHarness, broker.ActionToolCallStopped, `reason:"the external decision point gave no answer`); n != 9 {
		t.Fatalf("%d rows say the calls were stopped for want of an answer, want 9", n)
	}
	// The decision point back, and denying: that is a verdict on the agent's
	// calls, and two of them reach the threshold.
	r.pdp.AnswerRaw(0, "")
	r.pdp.Deny("no")
	for range 2 {
		if res := r.run("dana", "uptime"); res["status"] != "denied" {
			t.Fatalf("a denied call: %v", res)
		}
	}
	if active() {
		t.Fatal("two denials by the decision point did not count")
	}
}
