package api_test

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/k8s/k8stest"
)

type discoveryList struct {
	Issuer string         `json:"issuer"`
	Counts map[string]int `json:"counts"`
	Items  []struct {
		Class          string         `json:"class"`
		Namespace      string         `json:"namespace"`
		ServiceAccount string         `json:"service_account"`
		Subject        string         `json:"subject"`
		Label          string         `json:"label"`
		Workloads      []string       `json:"workloads"`
		Pods           int            `json:"pods"`
		Problem        string         `json:"problem"`
		Agent          map[string]any `json:"agent"`
	} `json:"items"`
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (l discoveryList) find(t *testing.T, ns, sa string) (class string, agent string, pods int, problem string, workloads []string) {
	t.Helper()
	for _, it := range l.Items {
		if it.Namespace == ns && it.ServiceAccount == sa {
			if it.Agent != nil {
				agent, _ = it.Agent["name"].(string)
			}
			return it.Class, agent, it.Pods, it.Problem, it.Workloads
		}
	}
	return "", "", 0, "", nil
}

// Phase 37: discovery reads the cluster with PAMvMCP's own service-account
// token, classifies each labelled workload against the registry, and registers
// a workload it sees — and only one it sees — as a bound agent that then
// authenticates with its own projected token.
func TestKubernetesDiscovery(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp"}})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}

	kube := k8stest.New(t, "sa-token-1")
	kube.SetPageSize(2) // every listing pages
	kube.AddPod("agents", "deployer-7f9-a", "deployer", map[string]string{api.AgentLabel: "deployer", "pod-template-hash": "7f9"}, "ReplicaSet/deployer-7f9")
	kube.AddPod("agents", "deployer-7f9-b", "deployer", map[string]string{api.AgentLabel: "deployer", "pod-template-hash": "7f9"}, "ReplicaSet/deployer-7f9")
	kube.AddPod("agents", "reporter-0", "reporter", map[string]string{api.AgentLabel: "reporter"}, "StatefulSet/reporter")
	kube.AddPod("agents", "weird-0", "weird", map[string]string{api.AgentLabel: "Not_Valid"}, "")
	kube.AddPod("agents", "web-0", "default", map[string]string{"app": "web"}, "") // not an agent
	kube.AddPod("ops", "cron-1", "cron", map[string]string{api.AgentLabel: "nightly"}, "Job/cron-1")
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("sa-token-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := k8s.New(kube.Config(k8s.FileToken(tokenFile)))
	if err != nil {
		t.Fatal(err)
	}
	disc := &api.Discovery{Client: client, Issuer: is.URL}
	pol := `
rules:
  - id: attested-inventory
    tool: list_targets
    when: { caller.identity_kind: jwt }
    effect: allow
`
	h := newMCPHarnessWith(t, pol, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
		o.K8sDiscovery = disc
	})
	late.st = h.st

	bind := func(name, sub string) {
		t.Helper()
		h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": name, "owner": "alice", "identity": map[string]any{"issuer": is.URL, "subject": sub}}, nil), 201)
	}
	bind("deployer", "system:serviceaccount:agents:deployer")
	bind("cron-bot", "system:serviceaccount:ops:cron")
	bind("gone", "system:serviceaccount:agents:gone")
	bind("spiffe-bot", "spiffe://example.org/ns/agents/sa/spiffe") // not a service account: never judged

	var l discoveryList
	h.want(h.do("GET", "/api/discovery/k8s", adminKey, nil, &l), 200)
	if l.Issuer != is.URL {
		t.Fatalf("issuer: %q", l.Issuer)
	}
	for _, c := range []struct {
		ns, sa, class, agent string
		pods                 int
	}{
		{"agents", "deployer", "registered", "deployer", 2},
		{"agents", "reporter", "unregistered", "", 1},
		{"agents", "weird", "unregistered", "", 1},
		{"ops", "cron", "mismatch", "cron-bot", 1},
		{"agents", "gone", "stale", "gone", 0},
	} {
		class, agent, pods, _, _ := l.find(t, c.ns, c.sa)
		if class != c.class || agent != c.agent || pods != c.pods {
			t.Fatalf("%s/%s: class %q agent %q pods %d, want %q %q %d", c.ns, c.sa, class, agent, pods, c.class, c.agent, c.pods)
		}
	}
	if _, _, _, problem, _ := l.find(t, "agents", "weird"); !strings.Contains(problem, "not a valid agent name") {
		t.Fatalf("weird label problem: %q", problem)
	}
	if _, _, _, _, wl := l.find(t, "agents", "deployer"); len(wl) != 1 || wl[0] != "Deployment/deployer" {
		t.Fatalf("deployer workloads: %v", wl)
	}
	if len(l.Items) != 5 || l.Counts["registered"] != 1 || l.Counts["mismatch"] != 1 || l.Counts["unregistered"] != 2 || l.Counts["stale"] != 1 {
		t.Fatalf("items %d counts %v", len(l.Items), l.Counts)
	}
	reqs := kube.Requests()
	if len(reqs) < 2 {
		t.Fatalf("no paging: %d requests", len(reqs))
	}
	for _, r := range reqs {
		if r.Auth != "Bearer sa-token-1" || r.Path != "/api/v1/pods" || !strings.Contains(r.Query, "labelSelector=pamvmcp.io%2Fagent") {
			t.Fatalf("request to the API server: %+v", r)
		}
	}

	// Only an administrator sees the cluster's agents (it embeds registry rows).
	var carol struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "auditor"}, &carol), 201)
	h.want(h.do("GET", "/api/discovery/k8s", carol.Token, nil, nil), 403)
	h.want(h.do("POST", "/api/discovery/k8s/register", carol.Token, map[string]any{"namespace": "agents", "service_account": "reporter", "owner": "alice"}, nil), 403)

	// Register the shadow agent in one call: the label names it.
	n := len(kube.Requests())
	var reg struct {
		Agent    map[string]any `json:"agent"`
		Workload map[string]any `json:"workload"`
	}
	h.want(h.do("POST", "/api/discovery/k8s/register", adminKey, map[string]any{"namespace": "agents", "service_account": "reporter", "owner": "alice", "environment": "prod"}, &reg), 201)
	if reg.Agent["name"] != "reporter" || reg.Agent["subject"] != "system:serviceaccount:agents:reporter" || reg.Agent["issuer"] != is.URL || reg.Agent["environment"] != "prod" || reg.Workload["class"] != "registered" {
		t.Fatalf("register: %+v", reg)
	}
	// It looked again, in that namespace only, before binding.
	if last := kube.Requests()[len(kube.Requests())-1]; len(kube.Requests()) == n || last.Path != "/api/v1/namespaces/agents/pods" {
		t.Fatalf("register did not re-read the namespace: %+v", last)
	}
	// The record says where the agent came from.
	var trail []store.AuditEvent
	h.want(h.do("GET", "/api/audit?limit=200", adminKey, nil, &trail), 200)
	var sawCreate bool
	for _, ev := range trail {
		if ev.Action == "agent.create" && strings.Contains(ev.Detail, "agent:reporter ") {
			sawCreate = strings.Contains(ev.Detail, "via:discovery namespace:agents service_account:reporter workloads:\"StatefulSet/reporter\"") &&
				strings.Contains(ev.Detail, `subject:"system:serviceaccount:agents:reporter"`) && ev.Actor == "admin"
		}
	}
	if !sawCreate {
		t.Fatal("agent.create does not record the discovery")
	}

	// The registered workload authenticates with its own projected token and
	// calls a tool, end to end.
	wtok := is.Token(t, "RS256", jwtidtest.Claims{Sub: "system:serviceaccount:agents:reporter"})
	resp, _ := h.rpc(wtok, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	h.want(resp, 200)
	sid := resp.Header.Get("Mcp-Session-Id")
	_, out := h.rpc(wtok, sid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	if sc := callResult(t, out); sc["status"] != "executed" {
		t.Fatalf("registered workload's call: %v", sc)
	}
	h.want(h.do("GET", "/api/discovery/k8s", adminKey, nil, &l), 200)
	if class, agent, _, _, _ := l.find(t, "agents", "reporter"); class != "registered" || agent != "reporter" {
		t.Fatalf("after register: %s %s", class, agent)
	}
	// Its lineage says discovery registered it, and from which workload
	// (PAMv2's Phase 36).
	made := h.lineageOf(int(reg.Agent["id"].(float64)), "")
	if sa := made.Agent.ServiceAccount; sa == nil || !sa.Discovered || sa.Namespace != "agents" || sa.Name != "reporter" || sa.Workloads != "StatefulSet/reporter" || made.Owner.CreatedBy != "admin" {
		t.Fatalf("a discovered agent's lineage: %+v %+v", made.Agent.ServiceAccount, made.Owner)
	}

	// Refusals: a service account running nothing labelled; a second binding;
	// a bad name; an unusable label without an explicit name.
	before, _ := h.st.ListAgentKeys(t.Context())
	h.want(h.do("POST", "/api/discovery/k8s/register", adminKey, map[string]any{"namespace": "agents", "service_account": "ghost", "owner": "alice"}, nil), 409)
	h.want(h.do("POST", "/api/discovery/k8s/register", adminKey, map[string]any{"namespace": "agents", "service_account": "default", "owner": "alice", "name": "web"}, nil), 409) // unlabelled
	h.want(h.do("POST", "/api/discovery/k8s/register", adminKey, map[string]any{"namespace": "agents", "service_account": "reporter", "owner": "alice", "name": "reporter-2"}, nil), 409)
	h.want(h.do("POST", "/api/discovery/k8s/register", adminKey, map[string]any{"namespace": "Agents", "service_account": "reporter", "owner": "alice"}, nil), 400)
	h.want(h.do("POST", "/api/discovery/k8s/register", adminKey, map[string]any{"namespace": "agents", "service_account": "weird", "owner": "alice"}, nil), 400)
	h.want(h.do("POST", "/api/discovery/k8s/register", adminKey, map[string]any{"namespace": "agents", "service_account": "weird", "owner": "nobody", "name": "weird-bot"}, nil), 400)
	if after, _ := h.st.ListAgentKeys(t.Context()); len(after) != len(before) {
		t.Fatalf("a refused registration created an agent: %d → %d", len(before), len(after))
	}
	h.want(h.do("POST", "/api/discovery/k8s/register", adminKey, map[string]any{"namespace": "agents", "service_account": "weird", "owner": "alice", "name": "weird-bot"}, &reg), 201)
	if reg.Workload["class"] != "mismatch" {
		t.Fatalf("explicitly named over an unusable label: %+v", reg.Workload)
	}

	// The workload goes away: its agent turns stale.
	kube.RemovePods("agents", "deployer")
	h.want(h.do("GET", "/api/discovery/k8s", adminKey, nil, &l), 200)
	if class, agent, _, _, _ := l.find(t, "agents", "deployer"); class != "stale" || agent != "deployer" {
		t.Fatalf("after the workload left: %s %s", class, agent)
	}

	// Scope: with a namespace list, the rest of the cluster is neither listed
	// nor judged, and registering outside it is refused.
	disc.Namespaces = []string{"agents"}
	h.want(h.do("GET", "/api/discovery/k8s", adminKey, nil, &l), 200)
	if class, _, _, _, _ := l.find(t, "ops", "cron"); class != "" {
		t.Fatalf("ops listed outside the scope: %s", class)
	}
	if last := kube.Requests()[len(kube.Requests())-1]; last.Path != "/api/v1/namespaces/agents/pods" {
		t.Fatalf("scoped listing: %+v", last)
	}
	h.want(h.do("POST", "/api/discovery/k8s/register", adminKey, map[string]any{"namespace": "ops", "service_account": "cron", "owner": "alice", "name": "nightly"}, nil), 400)
	disc.Namespaces = nil

	// PAMvMCP's projected token rotates on disk: the next listing uses it.
	kube.SetToken("sa-token-2")
	if err := os.WriteFile(tokenFile, []byte("sa-token-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.want(h.do("GET", "/api/discovery/k8s", adminKey, nil, nil), 200)
	if last := kube.Requests()[len(kube.Requests())-1]; last.Auth != "Bearer sa-token-2" {
		t.Fatalf("rotated token not used: %+v", last)
	}
	// The API server refuses the token: a 502 that says so, and never the token.
	kube.SetToken("sa-token-3")
	resp = h.do("GET", "/api/discovery/k8s", adminKey, nil, nil)
	body := readBody(t, resp)
	if resp.StatusCode != 502 || !strings.Contains(body, "401") || strings.Contains(body, "sa-token") {
		t.Fatalf("API server refusal: %d %s", resp.StatusCode, body)
	}
}

// Off unless configured: both routes say so.
func TestKubernetesDiscoveryOffByDefault(t *testing.T) {
	h := newMCPHarness(t, "rules:\n  - {id: r, tool: list_targets, effect: allow}\n")
	for _, r := range []struct{ method, path string }{{"GET", "/api/discovery/k8s"}, {"POST", "/api/discovery/k8s/register"}} {
		resp := h.do(r.method, r.path, adminKey, map[string]any{"namespace": "agents", "service_account": "x", "owner": "alice"}, nil)
		if body := readBody(t, resp); resp.StatusCode != 404 || !strings.Contains(body, "PAM_K8S_DISCOVERY") {
			t.Fatalf("%s %s: %d %s", r.method, r.path, resp.StatusCode, body)
		}
	}
}
