package api_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/k8s/k8stest"
)

const k8sToken = "k8s-sa-token-value-1"

const k8sPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: k8s-get
    tool: k8s_get
    agents: [bot, orch, worker]
    effect: allow
  - id: k8s-logs
    tool: k8s_logs
    agents: [bot]
    effect: allow
  - id: k8s-restart-needs-a-human
    tool: k8s_rollout_restart
    agents: [bot]
    effect: require_approval
    approvers: [ops]
  - id: jit-staging
    tool: request_access
    agents: [bot]
    effect: allow
  - id: orch-delegates
    tool: delegate
    agents: [orch]
    effect: allow
`

// k8sCluster is a fake API server holding two namespaces of workloads, a
// secret nobody may read, and pod logs, one of which echoes the token.
func k8sCluster(t *testing.T) *k8stest.Server {
	t.Helper()
	srv := k8stest.New(t, k8sToken)
	srv.AddPod("payments", "api-7d9-abc", "api", map[string]string{"app": "api"}, "ReplicaSet/api-7d9")
	srv.AddPod("payments", "worker-1", "worker", map[string]string{"app": "worker"}, "")
	srv.AddPod("kube-system", "coredns-1", "coredns", map[string]string{"k8s-app": "kube-dns"}, "")
	srv.AddPod("web", "front-1", "front", map[string]string{"app": "front"}, "")
	srv.AddPod("batch", "job-1", "job", map[string]string{"app": "job"}, "")
	srv.AddObject("apps", "v1", "deployments", "payments", map[string]any{
		"metadata": map[string]any{"name": "api", "generation": 3.0, "labels": map[string]any{"app": "api"},
			"managedFields": []any{map[string]any{"manager": "kubectl-client-side-apply"}},
			"annotations":   map[string]any{"kubectl.kubernetes.io/last-applied-configuration": `{"spec":{}}`}},
		"spec": map[string]any{"replicas": 2.0, "template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "api"}}}},
	})
	srv.AddObject("apps", "v1", "deployments", "kube-system", map[string]any{"metadata": map[string]any{"name": "coredns", "generation": 1.0}})
	srv.AddObject("", "v1", "configmaps", "payments", map[string]any{"metadata": map[string]any{"name": "api-config"}, "data": map[string]any{"LOG_LEVEL": "info"}})
	srv.AddObject("", "v1", "configmaps", "payments", map[string]any{"metadata": map[string]any{"name": "huge"}, "data": map[string]any{"blob": strings.Repeat("x", 9000)}})
	srv.AddObject("", "v1", "secrets", "payments", map[string]any{"metadata": map[string]any{"name": "db-creds"}, "data": map[string]any{"password": "aHVudGVyMg=="}})
	var lines []string
	for i := 1; i <= 10; i++ {
		lines = append(lines, fmt.Sprintf("line %d", i))
	}
	srv.SetLog("payments", "api-7d9-abc", "", strings.Join(lines, "\n")+"\nconnecting with token="+k8sToken+"\n")
	srv.SetLog("payments", "api-7d9-abc", "sidecar", "proxy ready\n")
	srv.SetLog("payments", "worker-1", "", strings.Repeat("w", 20000))
	return srv
}

// TestKubernetesTools proves Phase 40 end to end: a k8s target reached only
// with the vaulted service-account token, only inside the namespaces its
// grant names, only for the kinds in the table; nothing an agent sends can
// reach a secret, exec, attach, port-forward or proxy; a restart parks for a
// human and runs once, annotated with the call; the token appears in no
// response, trail row, chain row or result.
func TestKubernetesTools(t *testing.T) {
	srv := k8sCluster(t)
	h := newMCPHarnessWith(t, k8sPolicy, func(o *api.Options) {
		o.K8sTools = k8s.ToolConfig{Timeout: 5 * time.Second, MaxBytes: 8192}
	})
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	ca := string(srv.CA())

	// Administration: https only, a CA that is one, ca on k8s alone.
	for _, bad := range []map[string]any{
		{"name": "prod-cluster", "kind": "k8s", "url": "http://" + srv.Listener.Addr().String(), "ca": ca},
		{"name": "prod-cluster", "kind": "k8s", "url": srv.URL + "/api", "ca": ca},
		{"name": "prod-cluster", "kind": "k8s", "url": "https://user:pw@" + srv.Listener.Addr().String(), "ca": ca},
		{"name": "prod-cluster", "kind": "k8s", "url": srv.URL, "ca": "not a certificate"},
		{"name": "prod-cluster", "kind": "k8s", "url": srv.URL, "ca": ca, "allow": []string{"GET /**"}},
		{"name": "plain", "kind": "ssh", "host": "10.0.0.1", "ca": ca},
	} {
		h.want(h.do("POST", "/api/targets", adminKey, bad, nil), 400)
	}
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "prod-cluster", "kind": "k8s", "url": srv.URL + "/", "ca": ca}, &tgt), 201)
	id := int(tgt["id"].(float64))
	if tgt["url"] != srv.URL || tgt["ca"] != ca || tgt["kind"] != "k8s" {
		t.Fatalf("created: %v", tgt)
	}
	creds := fmt.Sprintf("/api/targets/%d/credentials", id)
	h.want(h.do("POST", creds, adminKey, map[string]any{"kind": "password", "username": "x", "secret": "nope"}, nil), 400)
	h.want(h.do("POST", creds, adminKey, map[string]any{"secret": k8sToken}, nil), 400) // no service account named
	h.want(h.do("POST", creds, adminKey, map[string]any{"username": "Bad_Name", "secret": k8sToken}, nil), 400)
	var cred map[string]any
	h.want(h.do("POST", creds, adminKey, map[string]any{"username": "pamvmcp-reader", "secret": k8sToken}, &cred), 201) // bearer by default
	if cred["kind"] != "bearer" || strings.Contains(fmt.Sprint(cred), k8sToken) {
		t.Fatalf("credential: %v", cred)
	}
	grants := fmt.Sprintf("/api/targets/%d/grants", id)
	many := make([]string, 33)
	for i := range many {
		many[i] = fmt.Sprintf("ns-%d", i)
	}
	for _, bad := range []map[string]any{
		{"agent": "bot"},
		{"agent": "bot", "namespaces": []string{}},
		{"agent": "bot", "namespaces": []string{"Payments"}},
		{"agent": "bot", "namespaces": []string{"*"}},
		{"agent": "bot", "namespaces": many},
	} {
		h.want(h.do("POST", grants, adminKey, bad, nil), 400)
	}
	var all []map[string]any
	h.want(h.do("GET", "/api/targets", adminKey, nil, &all), 200)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", int(all[0]["id"].(float64))), adminKey, map[string]any{"agent": "rogue", "namespaces": []string{"payments"}}, nil), 400) // web-01 is ssh
	var g map[string]any
	h.want(h.do("POST", grants, adminKey, map[string]any{"agent": "bot", "namespaces": []string{" web ", "payments", "payments"}}, &g), 201)
	if fmt.Sprint(g["namespaces"]) != "[payments web]" {
		t.Fatalf("grant: %v", g)
	}
	// A second cluster on the same API server, with a token but no grant.
	var tgt2 map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "stage-cluster", "kind": "k8s", "url": srv.URL, "ca": ca}, &tgt2), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", int(tgt2["id"].(float64))), adminKey, map[string]any{"username": "pamvmcp-reader", "secret": k8sToken}, nil), 201)

	sid := h.initialize(h.botKey)
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": tool, "arguments": args})
		return callResult(t, out)
	}
	get := func(args map[string]any) map[string]any {
		t.Helper()
		base := map[string]any{"target": "prod-cluster", "namespace": "payments"}
		for k, v := range args {
			base[k] = v
		}
		return call("k8s_get", base)
	}
	result := func(res map[string]any) map[string]any {
		t.Helper()
		if res["status"] != "executed" {
			t.Fatalf("not executed: %v", res)
		}
		return res["result"].(map[string]any)
	}

	// The agent sees the cluster with the namespaces its grant names.
	targets := result(call("list_targets", map[string]any{}))["targets"].([]any)
	var listed map[string]any
	for _, x := range targets {
		if m := x.(map[string]any); m["name"] == "prod-cluster" {
			listed = m
		} else if m["name"] == "stage-cluster" {
			t.Fatal("an ungranted k8s target is visible")
		}
	}
	if listed == nil || listed["url"] != srv.URL || fmt.Sprint(listed["namespaces"]) != "[payments web]" {
		t.Fatalf("list_targets: %v", targets)
	}

	// Reads: a page of pods, a selection, one deployment trimmed of
	// managedFields and the last-applied copy, a configmap.
	r := result(get(map[string]any{"kind": "pods"}))
	if r["count"].(float64) != 2 || r["more"] != false || len(r["items"].([]any)) != 2 {
		t.Fatalf("pods: %v", r)
	}
	r = result(get(map[string]any{"kind": "pods", "label_selector": "app=api", "limit": 5}))
	if r["count"].(float64) != 1 || r["label_selector"] != "app=api" {
		t.Fatalf("selected pods: %v", r)
	}
	r = result(get(map[string]any{"kind": "deployments", "name": "api"}))
	md := r["object"].(map[string]any)["metadata"].(map[string]any)
	if r["name"] != "api" || md["name"] != "api" || md["managedFields"] != nil || md["annotations"] != nil {
		t.Fatalf("deployment: %v", r)
	}
	if r = result(get(map[string]any{"kind": "configmaps", "name": "api-config"})); r["object"].(map[string]any)["data"].(map[string]any)["LOG_LEVEL"] != "info" {
		t.Fatalf("configmap: %v", r)
	}
	// An answer over the bound is an error, not half an object.
	if res := get(map[string]any{"kind": "configmaps", "name": "huge"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "over the bound") {
		t.Fatalf("huge: %v", res)
	}
	seen := srv.Requests()
	if len(seen) != 5 || seen[0].Path != "/api/v1/namespaces/payments/pods" || seen[0].Query != "limit=100" ||
		seen[1].Query != "labelSelector=app%3Dapi&limit=5" || seen[2].Path != "/apis/apps/v1/namespaces/payments/deployments/api" {
		t.Fatalf("API saw %+v", seen)
	}
	for _, s := range seen {
		if s.Auth != "Bearer "+k8sToken || s.Method != "GET" {
			t.Fatalf("request: %+v", s)
		}
	}

	// Refused before policy, nothing sent: secrets, kinds off the table,
	// names and namespaces bent into paths, selectors outside the grammar,
	// name and selector at once, limits out of range, unknown arguments.
	before := len(srv.Requests())
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"kind": "secrets"}, "secrets are never readable"},
		{map[string]any{"kind": "secrets", "name": "db-creds"}, "secrets are never readable"},
		{map[string]any{"kind": "pods/exec"}, "kind must be one of"},
		{map[string]any{"kind": "pods/log"}, "kind must be one of"},
		{map[string]any{"kind": "nodes"}, "kind must be one of"},
		{map[string]any{"kind": "Pods"}, "kind must be one of"},
		{map[string]any{"kind": "pods", "name": "api-7d9-abc/exec"}, "name must be"},
		{map[string]any{"kind": "pods", "name": "../secrets/db-creds"}, "name must be"},
		{map[string]any{"kind": "pods", "name": "api%2Fexec"}, "name must be"},
		{map[string]any{"kind": "deployments", "name": "api/scale"}, "name must be"},
		{map[string]any{"kind": "pods", "namespace": "../kube-system"}, "namespace must be"},
		{map[string]any{"kind": "pods", "namespace": "payments/secrets"}, "namespace must be"},
		{map[string]any{"kind": "pods", "label_selector": "app in (api,worker)"}, "label_selector"},
		{map[string]any{"kind": "pods", "label_selector": "app = api"}, "label_selector"},
		{map[string]any{"kind": "pods", "name": "worker-1", "label_selector": "app=api"}, "name reads one object"},
		{map[string]any{"kind": "pods", "limit": 0}, "limit must be"},
		{map[string]any{"kind": "pods", "limit": 501}, "limit must be"},
		{map[string]any{"kind": "pods", "verb": "delete"}, "not declared"},
		{map[string]any{"kind": "pods", "username": "Bad_SA"}, "username must be"},
	} {
		if res := get(c.args); res["status"] != "failed" || !strings.Contains(res["reason"].(string), c.want) {
			t.Fatalf("%v: %v", c.args, res)
		}
	}
	if n := len(srv.Requests()); n != before {
		t.Fatalf("refused calls reached the API server: %+v", srv.Requests()[before:])
	}

	// Outside the grant's namespaces, though the kind and policy allow it:
	// refused before the token is opened, audited as k8s.blocked.
	for _, args := range []map[string]any{
		{"kind": "pods", "namespace": "kube-system"},
		{"kind": "deployments", "namespace": "kube-system", "name": "coredns"},
		{"kind": "pods", "namespace": "batch"},
	} {
		if res := get(args); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "outside this agent's grant") {
			t.Fatalf("%v: %v", args, res)
		}
	}
	if res := call("k8s_logs", map[string]any{"target": "prod-cluster", "namespace": "kube-system", "pod": "coredns-1"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "outside") {
		t.Fatalf("logs outside: %v", res)
	}
	if n := len(srv.Requests()); n != before {
		t.Fatal("a namespace outside the grant reached the API server")
	}
	// The other namespace the grant names works.
	if r := result(get(map[string]any{"kind": "pods", "namespace": "web"})); r["count"].(float64) != 1 {
		t.Fatalf("web pods: %v", r)
	}

	// Logs: the tail, a named container, the byte bound, and a line that
	// echoes the token scrubbed before the agent sees it.
	r = result(call("k8s_logs", map[string]any{"target": "prod-cluster", "namespace": "payments", "pod": "api-7d9-abc", "tail_lines": 3}))
	if r["log"] != "line 9\nline 10\nconnecting with token=[REDACTED:credential]\n" || r["truncated"] != false {
		t.Fatalf("logs: %q", r["log"])
	}
	if r = result(call("k8s_logs", map[string]any{"target": "prod-cluster", "namespace": "payments", "pod": "api-7d9-abc", "container": "sidecar", "since_seconds": 600, "previous": true})); r["log"] != "proxy ready\n" || r["container"] != "sidecar" {
		t.Fatalf("sidecar: %v", r)
	}
	if r = result(call("k8s_logs", map[string]any{"target": "prod-cluster", "namespace": "payments", "pod": "worker-1"})); r["truncated"] != true || r["bytes"].(float64) != 8192 {
		t.Fatalf("noisy: truncated %v, %v bytes", r["truncated"], r["bytes"])
	}
	last := srv.Requests()[len(srv.Requests())-2]
	if last.Path != "/api/v1/namespaces/payments/pods/api-7d9-abc/log" || last.Query != "container=sidecar&limitBytes=8192&previous=true&sinceSeconds=600&tailLines=200" {
		t.Fatalf("log request: %+v", last)
	}
	before = len(srv.Requests())
	for _, args := range []map[string]any{
		{"pod": "api-7d9-abc", "tail_lines": 0},
		{"pod": "api-7d9-abc", "tail_lines": 5001},
		{"pod": "api-7d9-abc", "since_seconds": 0},
		{"pod": "api-7d9-abc", "since_seconds": 7*24*3600 + 1},
		{"pod": "api-7d9-abc/exec"},
		{"pod": "api-7d9-abc", "container": "a/b"},
		{"pod": "api-7d9-abc", "follow": true},
	} {
		args["target"], args["namespace"] = "prod-cluster", "payments"
		if res := call("k8s_logs", args); res["status"] != "failed" {
			t.Fatalf("%v: %v", args, res)
		}
	}
	if len(srv.Requests()) != before {
		t.Fatal("a refused log read reached the API server")
	}

	// A restart parks for a human, reaches the cluster only once an approver
	// (not the owner) approves, and annotates the pod template with the call.
	var bob struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver", "groups": []string{"ops"}}, &bob), 201)
	for _, args := range []map[string]any{
		{"kind": "pods", "name": "api"},
		{"kind": "cronjobs", "name": "api"},
		{"kind": "deployments", "name": "api/status"},
	} {
		args["target"], args["namespace"] = "prod-cluster", "payments"
		if res := call("k8s_rollout_restart", args); res["status"] != "failed" {
			t.Fatalf("%v: %v", args, res)
		}
	}
	res := call("k8s_rollout_restart", map[string]any{"target": "prod-cluster", "namespace": "payments", "kind": "deployments", "name": "api"})
	if res["status"] != "pending_approval" || len(srv.Requests()) != before {
		t.Fatalf("restart: %v", res)
	}
	callID := res["call_id"].(string)
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", bob.Token, nil, nil), 200)
	_, out := h.rpc(h.botKey, sid, "", "broker/resume", map[string]any{"token": res["resume_token"]})
	r = result(callResult(t, out))
	if r["call"] != callID || r["generation"].(float64) != 4 || r["kind"] != "deployments" || r["name"] != "api" {
		t.Fatalf("restarted: %v", r)
	}
	patch := srv.Requests()[len(srv.Requests())-1]
	var body map[string]any
	_ = json.Unmarshal([]byte(patch.Body), &body)
	if patch.Method != "PATCH" || patch.Path != "/apis/apps/v1/namespaces/payments/deployments/api" || patch.Query != "fieldManager=pamvmcp" ||
		patch.ContentType != "application/strategic-merge-patch+json" || len(body) != 1 {
		t.Fatalf("patch: %+v", patch)
	}
	ann := srv.Object("apps", "v1", "deployments", "payments", "api")["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["annotations"].(map[string]any)
	if ann[api.CallAnnotation] != callID || ann[api.AgentAnnotation] != "bot" || ann[k8s.RestartedAtAnnotation] != r["restarted_at"] {
		t.Fatalf("annotations: %v", ann)
	}
	patches := 0
	for _, s := range srv.Requests() {
		if s.Method == "PATCH" {
			patches++
		}
	}
	if patches != 1 {
		t.Fatalf("the restart ran %d times", patches)
	}

	// Several tokens: the agent names the service account, or is refused.
	h.want(h.do("POST", creds, adminKey, map[string]any{"username": "pamvmcp-restarter", "secret": "restarter-token"}, nil), 201)
	if res := get(map[string]any{"kind": "pods"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "several service-account tokens") {
		t.Fatalf("ambiguous: %v", res)
	}
	if res := get(map[string]any{"kind": "pods", "username": "nobody"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "no token for service account") {
		t.Fatalf("unknown sa: %v", res)
	}
	result(get(map[string]any{"kind": "pods", "username": "pamvmcp-reader"}))
	// The restarter's token is one the cluster does not honour: a 401 that
	// names the status, never a token.
	res = get(map[string]any{"kind": "pods", "username": "pamvmcp-restarter"})
	if res["status"] != "failed" || !strings.Contains(res["reason"].(string), "401") || strings.Contains(res["reason"].(string), "restarter-token") {
		t.Fatalf("refused token: %v", res)
	}

	// Not a k8s target, an ungranted cluster: refused, nothing sent.
	before = len(srv.Requests())
	if res := call("k8s_get", map[string]any{"target": "web-01", "namespace": "payments", "kind": "pods"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "not a k8s target") {
		t.Fatalf("ssh target: %v", res)
	}
	if res := call("k8s_get", map[string]any{"target": "stage-cluster", "namespace": "web", "kind": "pods"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "not authorized") {
		t.Fatalf("ungranted: %v", res)
	}
	if len(srv.Requests()) != before {
		t.Fatal("a refused target was reached")
	}

	// Just-in-time access names its namespace: the grant carries exactly it.
	jit := func(args map[string]any) map[string]any {
		t.Helper()
		args["minutes"], args["justification"] = 30, "debug the web rollout"
		return call("request_access", args)
	}
	if res := jit(map[string]any{"target": "stage-cluster"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "namespace argument") {
		t.Fatalf("jit without namespace: %v", res)
	}
	if res := jit(map[string]any{"target": "web-01", "namespace": "web"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "k8s target only") {
		t.Fatalf("jit namespace on ssh: %v", res)
	}
	if res := jit(map[string]any{"target": "stage-cluster", "namespace": "Web"}); res["status"] != "failed" {
		t.Fatalf("jit bad namespace: %v", res)
	}
	r = result(jit(map[string]any{"target": "stage-cluster", "namespace": "web"}))
	if fmt.Sprint(r["namespaces"]) != "[web]" || r["existing"] != false {
		t.Fatalf("jit: %v", r)
	}
	if r := result(call("k8s_get", map[string]any{"target": "stage-cluster", "namespace": "web", "kind": "pods"})); r["count"].(float64) != 1 {
		t.Fatalf("jit read: %v", r)
	}
	if res := call("k8s_get", map[string]any{"target": "stage-cluster", "namespace": "payments", "kind": "pods"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "outside") {
		t.Fatalf("jit outside: %v", res)
	}
	if res := jit(map[string]any{"target": "stage-cluster", "namespace": "batch"}); res["status"] != "failed" || !strings.Contains(res["reason"].(string), "does not name namespace batch") {
		t.Fatalf("jit widening: %v", res)
	}
	if r := result(jit(map[string]any{"target": "stage-cluster", "namespace": "web"})); r["existing"] != true {
		t.Fatalf("jit again: %v", r)
	}

	// Nothing an agent sent reached a secret, exec, attach, port-forward or
	// proxy; the only verbs were GET and the one PATCH.
	for _, s := range srv.Requests() {
		for _, bad := range []string{"secrets", "exec", "attach", "portforward", "proxy", "..", "kube-system"} {
			if strings.Contains(s.Path, bad) {
				t.Fatalf("the API server saw %s %s", s.Method, s.Path)
			}
		}
		if s.Method != "GET" && s.Method != "PATCH" {
			t.Fatalf("verb %s", s.Method)
		}
	}

	// The record: k8s.blocked under the agent for each namespace refusal (a
	// risk signal), the target's CA and the grant's namespaces in the trail,
	// the token in no trail row, chain row or result.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit?limit=5000", adminKey, nil, &evs), 200)
	blocked, created, granted, jitIssued := 0, false, false, false
	for _, e := range evs {
		d := e["detail"].(string)
		switch e["action"] {
		case "k8s.blocked":
			if e["actor"] == "bot" && strings.Contains(d, "target:") && strings.Contains(d, "namespace:") {
				blocked++
			}
		case "target.create":
			created = created || (strings.Contains(d, "target:prod-cluster kind:k8s") && strings.Contains(d, "ca:sha256:"))
		case "grant.create":
			granted = granted || strings.Contains(d, "namespaces:payments,web")
		case "grant.jit_issued":
			jitIssued = jitIssued || strings.Contains(d, "namespace:web")
		}
		if strings.Contains(d, k8sToken) || strings.Contains(d, "restarter-token") {
			t.Fatalf("token in audit: %s", d)
		}
	}
	if blocked != 5 || !created || !granted || !jitIssued {
		t.Fatalf("trail: blocked %d, created %v, granted %v, jit %v", blocked, created, granted, jitIssued)
	}
	for _, ev := range mustChain(t, h) {
		if strings.Contains(ev.Detail, k8sToken) || strings.Contains(ev.Detail, "restarter-token") {
			t.Fatal("token in chain")
		}
	}
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	var risk map[string]any
	h.want(h.do("GET", fmt.Sprintf("/api/agents/%d/risk", int(agents[0]["id"].(float64))), adminKey, nil, &risk), 200)
	// A k8s.blocked is a command_blocked of the one engine (PAMv2's Phase 13).
	if !strings.Contains(fmt.Sprint(risk["signals"]), "command_blocked") {
		t.Fatalf("risk: %v", risk)
	}
}

// TestKubernetesToolsDelegated: a sub-agent reaches only the namespaces every
// agent its authority passed through holds (Phase 31 × Phase 40): its own
// grant names payments and batch, its delegator's payments and web, so it
// sees and reaches payments alone.
func TestKubernetesToolsDelegated(t *testing.T) {
	srv := k8sCluster(t)
	h := newMCPHarnessWith(t, k8sPolicy, func(o *api.Options) { o.K8sTools = k8s.ToolConfig{Timeout: 5 * time.Second} })
	keys := map[string]string{}
	for _, a := range []string{"orch", "worker"} {
		var ag struct {
			Key string `json:"key"`
		}
		h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": a, "owner": "alice"}, &ag), 201)
		keys[a] = ag.Key
	}
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "prod-cluster", "kind": "k8s", "url": srv.URL, "ca": string(srv.CA())}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "pamvmcp-reader", "secret": k8sToken}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "orch", "namespaces": []string{"payments", "web"}}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "worker", "namespaces": []string{"payments", "batch"}}, nil), 201)

	osid := h.initialize(keys["orch"])
	res := callResult(t, mustRPC(h, keys["orch"], osid, "tools/call", map[string]any{"name": "delegate",
		"arguments": map[string]any{"agent": "worker", "minutes": 10, "tools": []string{"list_targets", "k8s_get"}}}))
	if res["status"] != "executed" {
		t.Fatalf("delegate: %v", res)
	}
	token := res["result"].(map[string]any)["token"].(string)
	sid := h.initialize(token)
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		return callResult(t, mustRPC(h, token, sid, "tools/call", map[string]any{"name": tool, "arguments": args}))
	}
	lt := call("list_targets", map[string]any{})
	if ts := lt["result"].(map[string]any)["targets"].([]any); len(ts) != 1 || fmt.Sprint(ts[0].(map[string]any)["namespaces"]) != "[payments]" {
		t.Fatalf("child targets: %v", ts)
	}
	if r := call("k8s_get", map[string]any{"target": "prod-cluster", "namespace": "payments", "kind": "pods"}); r["status"] != "executed" {
		t.Fatalf("payments: %v", r)
	}
	for _, ns := range []string{"web", "batch"} { // the delegator's alone, the child's alone
		if r := call("k8s_get", map[string]any{"target": "prod-cluster", "namespace": ns, "kind": "pods"}); r["status"] != "failed" || !strings.Contains(r["reason"].(string), "outside") {
			t.Fatalf("%s: %v", ns, r)
		}
	}
	for _, s := range srv.Requests() {
		if !strings.HasPrefix(s.Path, "/api/v1/namespaces/payments/") {
			t.Fatalf("the API server saw %s", s.Path)
		}
	}
}
