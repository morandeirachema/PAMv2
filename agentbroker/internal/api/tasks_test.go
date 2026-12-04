package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
)

// Phase 66 — parked calls as MCP Tasks.

const taskPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: plans
    tool: request_plan
    effect: allow
  - id: creds-need-a-human
    tool: list_credentials
    effect: require_approval
    approvers: [sre]
    reason: "credentials are listed with a second pair of eyes"
`

// tasksMeta is the _meta of a request that declares the Tasks extension.
func tasksMeta() map[string]any {
	meta := mcp.RequestMetaFor("task-client", "1")
	meta[mcp.MetaClientCapabilities] = map[string]any{"extensions": map[string]any{mcp.ExtensionTasks: map[string]any{}}}
	return meta
}

// taskRig is a front door whose list_credentials waits for a human of sre.
type taskRig struct {
	*mcpHarness
	sre string
}

func newTaskRig(t *testing.T) *taskRig {
	t.Helper()
	h := newMCPHarness(t, taskPolicy)
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var u struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "sam", "role": "approver", "groups": []string{"sre"}}, &u), 201)
	return &taskRig{mcpHarness: h, sre: u.Token}
}

// park makes the call that waits for a human, declaring the extension, and
// returns the task it was answered with.
func (r *taskRig) park(key string) map[string]any {
	r.t.Helper()
	status, out := modern(r.mcpHarness, modernMsg{key: key, meta: tasksMeta(), method: "tools/call",
		params: map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}}})
	if status != 200 {
		r.t.Fatalf("the parking call: %d %v", status, out)
	}
	task, _ := out["result"].(map[string]any)
	if task["resultType"] != mcp.ResultTask || task["status"] != mcp.TaskWorking || task["taskId"] == nil {
		r.t.Fatalf("a parked call, to a client that declared tasks: %v", task)
	}
	return task
}

// task sends one of the three task methods for a task id, as the extension
// has a client send it: the id mirrored in Mcp-Name.
func (r *taskRig) task(key, method, id string, declare bool) (int, map[string]any) {
	r.t.Helper()
	m := modernMsg{key: key, method: method, params: map[string]any{"taskId": id}, header: map[string]string{mcp.HeaderName: id}}
	if declare {
		m.meta = tasksMeta()
	}
	if method == mcp.MethodTasksUpdate {
		m.params["inputResponses"] = map[string]any{}
	}
	return modern(r.mcpHarness, m)
}

func errorCode(out map[string]any) float64 {
	e, _ := out["error"].(map[string]any)
	code, _ := e["code"].(float64)
	return code
}

// TestParkedCallAsATask: a client of the modern revision that declares the
// Tasks extension parks a call, polls it, is decided and completes: the
// task's result is what the call would have answered, delivered once. A
// client that does not declare it gets pending_approval as before, and is
// told which capability the task methods need. A task id is useless to
// another subject. A denial completes with isError; a cancellation ends
// cancelled; the kill switch holds a task as it holds a collection.
func TestParkedCallAsATask(t *testing.T) {
	r := newTaskRig(t)
	// The server says it speaks the extension.
	status, out := modern(r.mcpHarness, modernMsg{key: r.botKey, method: "server/discover"})
	caps, _ := out["result"].(map[string]any)["capabilities"].(map[string]any)
	if ext, _ := caps["extensions"].(map[string]any); status != 200 || ext[mcp.ExtensionTasks] == nil {
		t.Fatalf("server/discover: %d %v", status, caps)
	}

	// Parked: a task, in the extension's fields, and nothing of the outcome.
	task := r.park(r.botKey)
	id := task["taskId"].(string)
	created, err1 := time.Parse(time.RFC3339, fmt.Sprint(task["createdAt"]))
	_, err2 := time.Parse(time.RFC3339, fmt.Sprint(task["lastUpdatedAt"]))
	ttl, _ := task["ttlMs"].(float64)
	if err1 != nil || err2 != nil || time.Since(created) > time.Minute || ttl < 3_500_000 || ttl > 3_600_000 || task["pollIntervalMs"] != float64(5000) ||
		!strings.Contains(fmt.Sprint(task["statusMessage"]), "awaiting a human's decision") {
		t.Fatalf("the task's fields: %v", task)
	}
	for _, leaked := range []string{"structuredContent", "content", "resume_token", "isError", "result"} {
		if _, has := task[leaked]; has {
			t.Fatalf("a task carries %s: %v", leaked, task)
		}
	}
	if task["_meta"].(map[string]any)[mcp.MetaServerInfo] == nil {
		t.Fatalf("a task out of the revision's form: %v", task)
	}
	pending := func() int {
		var queue []map[string]any
		r.want(r.do("GET", "/api/approvals", r.sre, nil, &queue), 200)
		return len(queue)
	}
	if pending() != 1 {
		t.Fatal("the task is not a parked call in the approvers' queue")
	}

	// Polled: still working, as often as asked.
	for i := 0; i < 3; i++ {
		status, out := r.task(r.botKey, mcp.MethodTasksGet, id, true)
		got, _ := out["result"].(map[string]any)
		if status != 200 || got["resultType"] != mcp.ResultComplete || got["status"] != mcp.TaskWorking || got["taskId"] != id || got["ttlMs"] != task["ttlMs"] || got["createdAt"] != task["createdAt"] || got["result"] != nil {
			t.Fatalf("poll %d: %d %v", i, status, out)
		}
	}
	// The id is mirrored in Mcp-Name, or the request is not served.
	if status, out := modern(r.mcpHarness, modernMsg{key: r.botKey, meta: tasksMeta(), method: mcp.MethodTasksGet, params: map[string]any{"taskId": id}}); status != 400 || errorCode(out) != mcp.CodeHeaderMismatch {
		t.Fatalf("tasks/get with no Mcp-Name: %d %v", status, out)
	}
	if status, out := modern(r.mcpHarness, modernMsg{key: r.botKey, meta: tasksMeta(), method: mcp.MethodTasksGet, params: map[string]any{"taskId": id}, header: map[string]string{mcp.HeaderName: "another"}}); status != 400 || errorCode(out) != mcp.CodeHeaderMismatch {
		t.Fatalf("tasks/get with another Mcp-Name: %d %v", status, out)
	}

	// A client that did not declare the extension is told what the methods
	// need, for each of them, and nothing is touched.
	for _, method := range []string{mcp.MethodTasksGet, mcp.MethodTasksCancel, mcp.MethodTasksUpdate} {
		status, out := r.task(r.botKey, method, id, false)
		e, _ := out["error"].(map[string]any)
		data, _ := e["data"].(map[string]any)
		need, _ := data["requiredCapabilities"].(map[string]any)
		ext, _ := need["extensions"].(map[string]any)
		if status != 400 || e["code"] != float64(mcp.CodeMissingCapability) || ext[mcp.ExtensionTasks] == nil {
			t.Fatalf("%s from a client that did not declare tasks: %d %v", method, status, out)
		}
	}
	// And its own parking call is answered as it always was.
	plain := modernCall(r.mcpHarness, r.rogueKey, "", "list_credentials", map[string]any{"target": "web-01"})
	if plain["status"] != "pending_approval" || plain["resume_token"] == nil || plain["denied"] != nil {
		t.Fatalf("a parked call, to a client without tasks: %v", plain)
	}

	// The id is the subject's that parked the call: another agent finds no
	// task, cancels none, and changes nothing.
	for _, method := range []string{mcp.MethodTasksGet, mcp.MethodTasksCancel, mcp.MethodTasksUpdate} {
		if status, out := r.task(r.rogueKey, method, id, true); status != 200 || errorCode(out) != mcp.CodeInvalidParams {
			t.Fatalf("%s by another subject: %d %v", method, status, out)
		}
	}
	for _, bad := range []string{"nothing", "tok.zz.zz", "tok.1", "tok.9.1", ".1.2", strings.Repeat("x", 300) + ".1.2"} {
		if status, out := r.task(r.botKey, mcp.MethodTasksGet, bad, true); status != 200 || errorCode(out) != mcp.CodeInvalidParams || !strings.Contains(fmt.Sprint(out["error"]), "Task not found") {
			t.Fatalf("task id %q: %d %v", bad, status, out)
		}
	}
	if pending() != 2 {
		t.Fatalf("%d calls wait after the strangers' attempts, want 2", pending())
	}
	// A response nobody asked for is acknowledged and ignored.
	if status, out := r.task(r.botKey, mcp.MethodTasksUpdate, id, true); status != 200 || out["error"] != nil || out["result"].(map[string]any)["resultType"] != mcp.ResultComplete {
		t.Fatalf("tasks/update: %d %v", status, out)
	}

	// The human decides, out of band. The kill switch holds the task as it
	// holds a collection: nothing delivered, nothing spent.
	callID := broker.ParseFields(mustChain(t, r.mcpHarness)[0].Detail)["call"]
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.sre, map[string]any{"reason": "ok"}, nil), 200)
	r.want(r.do("POST", "/api/killswitch", adminKey, map[string]any{"engaged": true, "reason": "incident 7"}, nil), 200)
	status, out = r.task(r.botKey, mcp.MethodTasksGet, id, true)
	if held, _ := out["result"].(map[string]any); status != 200 || held["status"] != mcp.TaskWorking || !strings.Contains(fmt.Sprint(held["statusMessage"]), "incident 7") || held["result"] != nil {
		t.Fatalf("a task under the kill switch: %d %v", status, out)
	}
	r.want(r.do("POST", "/api/killswitch", adminKey, map[string]any{"engaged": false, "reason": "over"}, nil), 200)

	// Completed: the result is what the call would have answered, once.
	resumed := countRows(t, r.mcpHarness, broker.ActionToolCallResumed, "")
	status, out = r.task(r.botKey, mcp.MethodTasksGet, id, true)
	done, _ := out["result"].(map[string]any)
	result, _ := done["result"].(map[string]any)
	answer, _ := result["structuredContent"].(map[string]any)
	if status != 200 || done["status"] != mcp.TaskCompleted || done["resultType"] != mcp.ResultComplete || done["ttlMs"] != float64(0) || result["isError"] != false ||
		answer["status"] != "executed" || answer["call_id"] != callID || answer["result"] == nil || len(result["content"].([]any)) != 1 {
		t.Fatalf("the completed task: %d %v", status, out)
	}
	if n := countRows(t, r.mcpHarness, broker.ActionToolCallResumed, "call:"+callID); n != 1 || countRows(t, r.mcpHarness, broker.ActionToolCallResumed, "") != resumed+1 {
		t.Fatalf("%d collection rows for the task", n)
	}
	if status, out := r.task(r.botKey, mcp.MethodTasksGet, id, true); status != 200 || errorCode(out) != mcp.CodeInvalidParams {
		t.Fatalf("a delivered task, asked for again: %d %v", status, out)
	}

	// A denial is a completed task whose result is an error.
	denied := r.park(r.botKey)
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", r.sre, nil, &queue), 200)
	var deniedCall string
	for _, q := range queue {
		if q["agent"] == "bot" {
			deniedCall = q["call_id"].(string)
		}
	}
	r.want(r.do("POST", "/api/approvals/"+deniedCall+"/deny", r.sre, map[string]any{"reason": "not today"}, nil), 200)
	status, out = r.task(r.botKey, mcp.MethodTasksGet, denied["taskId"].(string), true)
	done, _ = out["result"].(map[string]any)
	result, _ = done["result"].(map[string]any)
	if answer, _ := result["structuredContent"].(map[string]any); status != 200 || done["status"] != mcp.TaskCompleted || result["isError"] != true || answer["status"] != "denied" {
		t.Fatalf("a denied task: %d %v", status, out)
	}

	// A cancellation withdraws the call: nobody can approve it any more, and
	// the task ends cancelled, with no result.
	cancelled := r.park(r.botKey)
	cid := cancelled["taskId"].(string)
	before := pending()
	if status, out := r.task(r.botKey, mcp.MethodTasksCancel, cid, true); status != 200 || out["error"] != nil || len(out["result"].(map[string]any)) != 2 {
		t.Fatalf("tasks/cancel: %d %v", status, out)
	}
	if pending() != before-1 || countRows(t, r.mcpHarness, broker.ActionToolCallWithdrawn, "") != 1 {
		t.Fatalf("the cancelled task still waits for a human (%d before, %d now)", before, pending())
	}
	status, out = r.task(r.botKey, mcp.MethodTasksGet, cid, true)
	if gone, _ := out["result"].(map[string]any); status != 200 || gone["status"] != mcp.TaskCancelled || gone["result"] != nil {
		t.Fatalf("a cancelled task: %d %v", status, out)
	}
	if status, out := r.task(r.botKey, mcp.MethodTasksCancel, cid, true); status != 200 || errorCode(out) != mcp.CodeInvalidParams {
		t.Fatalf("cancelling it twice: %d %v", status, out)
	}

	// A call that does not park is a result, whatever the client declared;
	// and collect_result, which answers pending for a call still waiting, is
	// not itself a task.
	status, out = modern(r.mcpHarness, modernMsg{key: r.botKey, meta: tasksMeta(), method: "tools/call", params: map[string]any{"name": "list_targets", "arguments": map[string]any{}}})
	if res, _ := out["result"].(map[string]any); status != 200 || res["resultType"] != mcp.ResultComplete || res["taskId"] != nil || res["structuredContent"] == nil {
		t.Fatalf("a call that ran, with tasks declared: %d %v", status, out)
	}
	status, out = modern(r.mcpHarness, modernMsg{key: r.rogueKey, meta: tasksMeta(), method: "tools/call",
		params: map[string]any{"name": "collect_result", "arguments": map[string]any{"resume_token": plain["resume_token"]}}})
	if res, _ := out["result"].(map[string]any); status != 200 || res["resultType"] != mcp.ResultComplete || res["taskId"] != nil {
		t.Fatalf("collect_result with tasks declared: %d %v", status, out)
	}
}

// TestTasksAndTheEarlierEra: a session of an earlier revision has no task
// methods and parks as it always did; a plan parks as a task like any call.
func TestTasksAndTheEarlierEra(t *testing.T) {
	r := newTaskRig(t)
	sid := r.initialize(r.botKey)
	res := callResult(t, mustRPC(r.mcpHarness, r.botKey, sid, "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}}))
	if res["status"] != "pending_approval" || res["resume_token"] == nil {
		t.Fatalf("a parked call in a session: %v", res)
	}
	resp, out := r.rpc(r.botKey, sid, "", mcp.MethodTasksGet, map[string]any{"taskId": "x.1.2"})
	if e, _ := out["error"].(map[string]any); resp.StatusCode != 200 || e["code"] != float64(mcp.CodeMethodNotFound) {
		t.Fatalf("tasks/get in a session of an earlier revision: %d %v", resp.StatusCode, out)
	}

	// A plan with a step that needs a human parks, and is a task.
	plan := planOf("rotate the web credentials", 10, planStep("list_credentials", map[string]any{"target": "web-01"}))
	status, got := modern(r.mcpHarness, modernMsg{key: r.botKey, meta: tasksMeta(), method: "tools/call", params: map[string]any{"name": "request_plan", "arguments": plan}})
	task, _ := got["result"].(map[string]any)
	if status != 200 || task["resultType"] != mcp.ResultTask || task["status"] != mcp.TaskWorking {
		t.Fatalf("a parked plan: %d %v", status, got)
	}
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", r.sre, nil, &queue), 200)
	var planCall string
	for _, q := range queue {
		if q["tool"] == "request_plan" {
			planCall = q["call_id"].(string)
		}
	}
	r.want(r.do("POST", "/api/approvals/"+planCall+"/approve", r.sre, map[string]any{"reason": "ok"}, nil), 200)
	status, got = r.task(r.botKey, mcp.MethodTasksGet, task["taskId"].(string), true)
	done, _ := got["result"].(map[string]any)
	result, _ := done["result"].(map[string]any)
	if answer, _ := result["structuredContent"].(map[string]any); status != 200 || done["status"] != mcp.TaskCompleted || answer["status"] != "executed" || answer["tool"] != "request_plan" {
		t.Fatalf("the approved plan's task: %d %v", status, got)
	}
}
