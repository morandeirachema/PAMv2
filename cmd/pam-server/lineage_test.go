package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/internal/agents/sshexec/sshtest"
)

const lineagePolicy = `
rules:
  - id: inventory
    tool: list_targets
    effect: allow
  - id: hand-on
    tool: delegate
    agents: [copilot]
    effect: allow
  - id: uptime
    tool: ssh_exec
    when: { args.command: uptime }
    effect: allow
`

// lineageServer is pam-server started as an operator starts it, with the
// agent broker on, and the credentials of whoever asks it.
type lineageServer struct {
	t         *testing.T
	base, mcp string
}

// do sends one request with a person's key and decodes the answer.
func (s *lineageServer) do(method, path, key string, body, out any) (int, string) {
	s.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			s.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, s.base+path, rd)
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			s.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return resp.StatusCode, string(raw)
}

// must is do, for a request that has to succeed.
func (s *lineageServer) must(method, path, key string, body, out any) string {
	s.t.Helper()
	code, raw := s.do(method, path, key, body, out)
	if code >= 300 {
		s.t.Fatalf("%s %s: %d %s", method, path, code, raw)
	}
	return raw
}

// call is one tools/call at an MCP door, on a session of its own.
func (s *lineageServer) call(url, header, key, tool string, args map[string]any) map[string]any {
	s.t.Helper()
	session := ""
	rpc := func(method string, params any) map[string]any {
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
		if err != nil {
			s.t.Fatal(err)
		}
		req.Header.Set(header, key)
		req.Header.Set("Content-Type", "application/json")
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			s.t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if session == "" {
			session = resp.Header.Get("Mcp-Session-Id")
		}
		var out map[string]any
		if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &out) != nil {
			s.t.Fatalf("%s at %s: %d %s", method, url, resp.StatusCode, body)
		}
		return out
	}
	rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "lineage", "version": "1"}})
	out := rpc("tools/call", map[string]any{"name": tool, "arguments": args})
	res, _ := out["result"].(map[string]any)
	if res == nil {
		s.t.Fatalf("%s: %v", tool, out)
	}
	sc, _ := res["structuredContent"].(map[string]any)
	return sc
}

// The lineage as a reader of it sees it: what the test asks of it.
type lineageView struct {
	Agent struct {
		Name, Status, Issuer, Subject string
		SignIn                        string `json:"sign_in"`
		ServiceAccount                *struct {
			Namespace, Name string
			Discovered      bool
		} `json:"service_account"`
	}
	Owner struct {
		Name        string
		Accountable bool
		CreatedBy   string `json:"created_by"`
		FirstOwner  string `json:"first_owner"`
		Changes     []struct{ By, From, To string }
	}
	OnBehalfOf struct {
		People []struct {
			User     string
			Accounts []string
			Calls    int
		}
		Delegations []struct {
			ID                                int64
			Role, Parent, Child, User, Status string
			Accounts, Tools                   []string
		}
	} `json:"on_behalf_of"`
	Reach []struct {
		Name, Kind, Via, Subject string
		SubjectType              string `json:"subject_type"`
		Served                   bool
		Grants                   []struct{ ID int64 }
		Credentials              []struct {
			ID                 int64
			Account, Kind, Use string
			CreatedAt          time.Time  `json:"created_at"`
			RotatedAt          *time.Time `json:"rotated_at"`
		}
		Calls  int
		Handed int `json:"handed_on_calls"`
	}
	Activity map[string]any
	Unused   []struct {
		What, Target, Evidence string
		ID                     int64
	}
	Risk     map[string]any
	Findings []map[string]any
	NotOnRec []string `json:"not_on_record"`
}

// TestAnAgentsLineage (PAMv2's Phase 36), in memory.
func TestAnAgentsLineage(t *testing.T) { agentsLineage(t, "memory") }

// TestAnAgentsLineagePostgres is the same, read back from a database.
func TestAnAgentsLineagePostgres(t *testing.T) { agentsLineage(t, rotationDB(t)) }

// agentsLineage starts pam-server as it ships, with the agent broker on, and
// lives an agent's history through its doors: a workload bound to a
// Kubernetes service account, whose owner changes, granted two hosts and
// admitted to a third by a label rule, calls ssh_exec on a real SSH server on
// its own and then for a person whose own agent delegated to it. One request
// then answers all of it: who it is, who answers for it, for whom it acted,
// what it may reach and why, with which credential the record says it did
// what it did, and what it was admitted to and never used; each part is the
// one its own screen shows, no secret is in it, and the read is on record.
func agentsLineage(t *testing.T, databaseURL string) {
	host := sshtest.Start(t, "root", "vaulted-pw-1")
	idp, cluster := jwtidtest.New(t, "pam-agents"), jwtidtest.New(t, "pam-agents")

	setMinimalEnv(t)
	listen, agents := freeAddr(t), freeAddr(t)
	t.Setenv("PAM_LISTEN_ADDR", listen)
	t.Setenv("PAM_AGENT_BROKER_LISTEN_ADDR", agents)
	t.Setenv("PAM_DATABASE_URL", databaseURL)
	t.Setenv("PAM_API_KEY_MODE", "always")
	t.Setenv("PAM_ADMIN_MCP", "true")
	t.Setenv("PAM_POLICY_FILE", writeTemp(t, "policy.yaml", lineagePolicy))
	t.Setenv("PAM_AGENT_ISSUERS_FILE", writeTemp(t, "issuers.yaml", fmt.Sprintf(
		"issuers:\n  - issuer: %s\n    jwks_url: %s\n    audience: pam-agents\n    delegation: user\n    scopes: ignore\n  - issuer: %s\n    jwks_url: %s\n    audience: pam-agents\n    scopes: ignore\n",
		idp.URL, idp.JWKSURL(), cluster.URL, cluster.JWKSURL())))
	t.Setenv("PAM_SSH_HOST_KEY", filepath.Join(t.TempDir(), "host.pem"))
	done := make(chan error, 1)
	go func() { done <- run() }()
	s := &lineageServer{t: t, base: "http://" + listen, mcp: "http://" + agents + "/mcp"}
	waitHealthz(t, http.DefaultClient, s.base+"/agents/healthz")
	defer shutDown(t, done)

	// People, agents and what they are granted.
	admin := os.Getenv("PAM_API_KEY") // the bootstrap administrator's, setMinimalEnv's
	person := func(name, role string) (id int64, key string) {
		var made struct {
			User  struct{ ID int64 }
			Token string
		}
		s.must("POST", "/agents/api/users", admin, map[string]any{"username": name, "role": role}, &made)
		return made.User.ID, made.Token
	}
	_, dana := person("dana", "admin")
	aliceID, _ := person("alice", "approver")
	_, erin := person("erin", "auditor")

	const subject = "system:serviceaccount:agents:deployer"
	agent := func(name string, identity map[string]any) int64 {
		var made struct{ Agent struct{ ID int64 } }
		s.must("POST", "/agents/api/agents", dana, map[string]any{"name": name, "owner": "dana", "purpose": "releases", "identity": identity}, &made)
		return made.Agent.ID
	}
	copilot := agent("copilot", map[string]any{"issuer": idp.URL, "client": "copilot-client"})
	deployer := agent("deployer", map[string]any{"issuer": cluster.URL, "subject": subject})
	agent("idler", map[string]any{"issuer": cluster.URL, "subject": "system:serviceaccount:agents:idler"})
	s.must("POST", fmt.Sprintf("/agents/api/agents/%d/owner", deployer), dana, map[string]any{"owner": "alice"}, nil)

	target := func(name string, accounts ...string) int64 {
		var made struct{ ID int64 }
		s.must("POST", "/agents/api/targets", dana, map[string]any{"name": name, "host": host.Host, "port": host.Port}, &made)
		for i, a := range accounts {
			s.must("POST", fmt.Sprintf("/agents/api/targets/%d/credentials", made.ID), dana, map[string]any{"username": a, "secret": fmt.Sprintf("vaulted-pw-%d", i+1)}, nil)
		}
		return made.ID
	}
	web, spare := target("web", "root", "deploy"), target("spare", "root")
	shared := target("shared", "root")
	for _, g := range []struct {
		target int64
		agent  string
	}{{web, "copilot"}, {web, "deployer"}, {spare, "deployer"}} {
		s.must("POST", fmt.Sprintf("/agents/api/targets/%d/grants", g.target), dana, map[string]any{"agent": g.agent}, nil)
	}
	// The third host by the server's own grant to the role every agent holds.
	s.must("POST", fmt.Sprintf("/api/targets/%d/grants", shared), admin, map[string]any{"subject_type": "role", "subject": "agent"}, nil)

	// And a desktop, which no agent tool opens.
	var desk struct{ ID int64 }
	s.must("POST", "/api/targets", admin, map[string]any{"name": "desk", "host": "10.0.0.9", "port": 3389, "os_type": "windows", "protocol": "rdp"}, &desk)
	s.must("POST", fmt.Sprintf("/api/targets/%d/grants", desk.ID), admin, map[string]any{"subject_type": "agent", "subject": "deployer"}, nil)

	// What it did: once as the workload it is, once for alice.
	workload := cluster.Token(t, "ES256", jwtidtest.Claims{Sub: subject})
	session := idp.Token(t, "ES256", jwtidtest.Claims{Sub: "alice", Extra: map[string]any{"client_id": "copilot-client"}})
	since := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	uptime := map[string]any{"target": "web", "command": "uptime", "username": "root"}
	if res := s.call(s.mcp, "Authorization", "Bearer "+workload, "ssh_exec", uptime); res["status"] != "executed" {
		t.Fatalf("the workload's call: %v", res)
	}
	res := s.call(s.mcp, "Authorization", "Bearer "+session, "delegate", map[string]any{"agent": "deployer", "minutes": 10, "tools": []string{"ssh_exec"}})
	if res["status"] != "executed" {
		t.Fatalf("the delegation: %v", res)
	}
	bearer := res["result"].(map[string]any)["token"].(string)
	if res := s.call(s.mcp, "Authorization", "Bearer "+bearer, "ssh_exec", uptime); res["status"] != "executed" {
		t.Fatalf("the call for alice: %v", res)
	}

	// Read by an auditor, whole, for one period.
	period := "?since=" + since + "&until=" + time.Now().Add(time.Minute).UTC().Format(time.RFC3339)
	read := func(id int64) (l lineageView, raw string) {
		raw = s.must("GET", fmt.Sprintf("/agents/api/agents/%d/lineage%s", id, period), erin, nil, &l)
		return l, raw
	}
	l, raw := read(deployer)

	// Who it is, and who answers for it.
	if a := l.Agent; a.Name != "deployer" || a.Status != "active" || a.SignIn != "token" || a.Issuer != cluster.URL || a.Subject != subject ||
		a.ServiceAccount == nil || a.ServiceAccount.Namespace != "agents" || a.ServiceAccount.Name != "deployer" || a.ServiceAccount.Discovered {
		t.Errorf("who it is: %+v %+v", a, a.ServiceAccount)
	}
	if o := l.Owner; o.Name != "alice" || !o.Accountable || o.CreatedBy != "dana" || o.FirstOwner != "dana" ||
		len(o.Changes) != 1 || o.Changes[0].By != "dana" || o.Changes[0].From != "dana" || o.Changes[0].To != "alice" {
		t.Errorf("who answers for it: %+v", o)
	}
	// On whose behalf.
	if p := l.OnBehalfOf.People; len(p) != 1 || p[0].User != "alice" || !slices.Equal(p[0].Accounts, []string{"alice"}) || p[0].Calls != 1 {
		t.Errorf("the people its calls ran for: %+v", p)
	}
	if d := l.OnBehalfOf.Delegations; len(d) != 1 || d[0].Role != "received" || d[0].Parent != "copilot" || d[0].User != "alice" || d[0].Status != "live" ||
		!slices.Equal(d[0].Tools, []string{"ssh_exec"}) || !slices.Equal(d[0].Accounts, []string{"alice"}) {
		t.Errorf("its delegations: %+v", d)
	}
	// What it may reach, why, and what the record says it used there.
	var reach []string
	for _, r := range l.Reach {
		line := fmt.Sprintf("%s %s %s:%s grants:%d calls:%d", r.Name, r.Via, r.SubjectType, r.Subject, len(r.Grants), r.Calls)
		for _, c := range r.Credentials {
			line += " " + c.Account + "=" + c.Use
			if c.ID == 0 || c.Kind != "password" || c.CreatedAt.IsZero() || c.RotatedAt != nil {
				t.Errorf("a credential on %s: %+v", r.Name, c)
			}
		}
		if r.Served != (r.Name != "desk") || r.Served != (r.Kind == "ssh") {
			t.Errorf("a target it may reach: %+v", r)
		}
		reach = append(reach, line)
	}
	slices.Sort(reach)
	if want := []string{
		"desk grant agent:deployer grants:1 calls:0",
		"shared grant role:agent grants:0 calls:0 root=unused",
		"spare grant agent:deployer grants:1 calls:0 root=unused",
		"web grant agent:deployer grants:1 calls:2 root=used deploy=unused",
	}; !slices.Equal(reach, want) {
		t.Errorf("what it may reach:\n%s\nwant\n%s", strings.Join(reach, "\n"), strings.Join(want, "\n"))
	}
	var unused []string
	for _, u := range l.Unused {
		unused = append(unused, u.What+" "+u.Target)
		if u.Evidence == "" || (u.ID == 0) != (u.What == "reach") {
			t.Errorf("a candidate for removal: %+v", u)
		}
	}
	slices.Sort(unused)
	if want := []string{"credential web", "grant desk", "grant spare", "reach shared"}; !slices.Equal(unused, want) {
		t.Errorf("what it did not use: %v, want %v", unused, want)
	}
	if len(l.NotOnRec) != 0 {
		t.Errorf("said not to be on record: %v", l.NotOnRec)
	}

	// Each part is what its own screen shows.
	var act struct{ Agents []map[string]any }
	s.must("GET", "/agents/api/activity"+period, erin, nil, &act)
	i := slices.IndexFunc(act.Agents, func(a map[string]any) bool { return a["agent"] == "deployer" })
	if i < 0 || !reflect.DeepEqual(act.Agents[i], l.Activity) {
		t.Errorf("its activity is not the activity report's:\n%v\n%v", l.Activity, act.Agents)
	}
	if l.Activity["privilege"] != "highest" {
		t.Errorf("its privilege class: %v", l.Activity["privilege"])
	}
	// The class counts what the server admits it to, not only the grants that
	// name it: idler reaches one host, by the grant to every agent's role.
	for _, a := range act.Agents {
		if a["agent"] == "idler" && a["privilege"] != "highest" {
			t.Errorf("the class of an agent admitted by its role: %v", a["privilege"])
		}
	}
	var risk map[string]any
	s.must("GET", fmt.Sprintf("/agents/api/agents/%d/risk", deployer), erin, nil, &risk)
	if risk["score"] != l.Risk["score"] || risk["level"] != l.Risk["level"] || !reflect.DeepEqual(risk["signals"], l.Risk["signals"]) {
		t.Errorf("its risk is not the risk report's: %v, %v", l.Risk, risk)
	}
	var reviews struct{ Findings []map[string]any }
	s.must("GET", "/agents/api/reviews", erin, nil, &reviews)
	about := 0
	for _, f := range reviews.Findings {
		if subj, _ := f["subject"].(string); subj == "agent deployer" || subj == "deployer" || strings.HasPrefix(subj, "deployer@") {
			about++
			if !slices.ContainsFunc(l.Findings, func(g map[string]any) bool { return reflect.DeepEqual(f, g) }) {
				t.Errorf("a finding that names it is not in its lineage: %v", f)
			}
		}
	}
	if about == 0 || about != len(l.Findings) {
		t.Errorf("%d findings name it, its lineage has %d: %v", about, len(l.Findings), l.Findings)
	}

	// The one that delegated: its grant is used by the call it handed on.
	c, craw := read(copilot)
	if len(c.Reach) != 2 || !slices.ContainsFunc(c.Unused, func(u struct {
		What, Target, Evidence string
		ID                     int64
	}) bool {
		return u.What == "reach" && u.Target == "shared"
	}) {
		t.Errorf("copilot's reach: %+v %+v", c.Reach, c.Unused)
	}
	for _, r := range c.Reach {
		if r.Name == "web" && (r.Handed != 1 || r.Calls != 0) {
			t.Errorf("the call copilot handed on: %+v", r)
		}
	}
	for _, u := range c.Unused {
		if u.What == "grant" {
			t.Errorf("a grant its delegation needs is called unused: %+v", u)
		}
	}
	if d := c.OnBehalfOf.Delegations; len(d) != 1 || d[0].Role != "gave" || d[0].Child != "deployer" {
		t.Errorf("copilot's delegations: %+v", d)
	}

	// The person's side.
	var hers struct {
		Username    string
		Accountable bool
		AnswersFor  []struct {
			Name  string
			Calls int
		} `json:"answers_for"`
		DelegatedTo []struct {
			Name        string
			Calls       int
			Delegations []struct{ ID int64 }
		} `json:"delegated_to"`
	}
	praw := s.must("GET", fmt.Sprintf("/agents/api/users/%d/agents%s", aliceID, period), erin, nil, &hers)
	if hers.Username != "alice" || !hers.Accountable || len(hers.AnswersFor) != 1 || hers.AnswersFor[0].Name != "deployer" || hers.AnswersFor[0].Calls != 2 {
		t.Errorf("the agents alice answers for: %s", praw)
	}
	if d := hers.DelegatedTo; len(d) != 2 || d[0].Name != "copilot" || d[0].Calls != 1 || d[1].Name != "deployer" || d[1].Calls != 1 || len(d[1].Delegations) != 1 {
		t.Errorf("the agents alice delegated to: %s", praw)
	}

	// Her assistant reads the same (pam___lineage).
	mcp := s.call(s.base+"/agents/admin/mcp", "X-API-Key", erin, "pam___lineage", map[string]any{"agent": "copilot",
		"since": since, "until": strings.TrimPrefix(period[strings.Index(period, "&until="):], "&until=")})
	var want map[string]any
	if err := json.Unmarshal([]byte(craw), &want); err != nil {
		t.Fatal(err)
	}
	delete(mcp, "risk") // its window ends now, so its start moves between two reads
	delete(want, "risk")
	if !reflect.DeepEqual(mcp, want) {
		t.Errorf("pam___lineage is not the lineage:\n%v\n%v", mcp, want)
	}

	// No secret is in any of it.
	for _, secret := range []string{"vaulted-pw", workload, session, bearer, admin, dana, erin, "secret_enc", "token_hash"} {
		if strings.Contains(raw+craw+praw, secret) {
			t.Errorf("a lineage holds %q", secret)
		}
	}
	// Nobody reads it without the trail's capability, and each read is there.
	// (In memory the agent broker's people are its own, and all may read.)
	plain := ""
	if databaseURL != "memory" {
		var made struct{ Token string }
		s.must("POST", "/api/users", admin, map[string]any{"username": "paul", "role": "user"}, &made)
		plain = made.Token
	}
	for _, path := range []string{fmt.Sprintf("/agents/api/agents/%d/lineage", deployer), fmt.Sprintf("/agents/api/users/%d/agents", aliceID)} {
		if code, _ := s.do("GET", path, plain, nil, nil); plain != "" && code != http.StatusForbidden {
			t.Errorf("%s for a person who may not read the trail: %d", path, code)
		}
		for who, key := range map[string]string{"an agent's token": workload, "a delegation": bearer, "nobody": ""} {
			if code, _ := s.do("GET", path, key, nil, nil); code != http.StatusUnauthorized {
				t.Errorf("%s for %s: %d", path, who, code)
			}
		}
	}
	var trail []struct{ Actor, Action, Detail string }
	s.must("GET", "/agents/api/audit?limit=500", erin, nil, &trail)
	reads := map[string]int{}
	for _, r := range trail {
		if r.Action == "agent.lineage_read" {
			reads[r.Actor+" "+strings.Fields(r.Detail)[0]]++
		}
	}
	if !reflect.DeepEqual(reads, map[string]int{"erin agent:deployer": 1, "erin agent:copilot": 2, `erin person:"alice"`: 1}) {
		t.Errorf("the reads on record: %v", reads)
	}
	if code, body := s.do("GET", "/agents/api/agents/999999/lineage", erin, nil, nil); code != http.StatusNotFound {
		t.Errorf("an agent there is not: %d %s", code, body)
	}

	// A target renamed since is not one the agent never used: the record has
	// its calls under the old name, and the lineage says so.
	var row map[string]any
	s.must("GET", fmt.Sprintf("/api/targets/%d", web), admin, nil, &row)
	row["name"] = "www"
	s.must("PUT", fmt.Sprintf("/api/targets/%d", web), admin, row, nil)
	var after lineageView
	s.must("GET", fmt.Sprintf("/agents/api/agents/%d/lineage%s", deployer, period), dana, nil, &after)
	for _, r := range after.Reach {
		for _, c := range r.Credentials {
			if want := map[bool]string{true: "not_said", false: "unused"}[r.Name == "www"]; c.Use != want {
				t.Errorf("after the rename, %s on %s is %s, want %s", c.Account, r.Name, c.Use, want)
			}
		}
	}
	if len(after.NotOnRec) != 1 || !strings.Contains(after.NotOnRec[0], "www") || !strings.Contains(after.NotOnRec[0], "web") {
		t.Errorf("the rename is not said: %v", after.NotOnRec)
	}
	unused = nil
	for _, u := range after.Unused {
		unused = append(unused, u.What+" "+u.Target)
	}
	slices.Sort(unused)
	if want := []string{"grant desk", "grant spare", "reach shared"}; !slices.Equal(unused, want) {
		t.Errorf("after the rename, unused: %v, want %v", unused, want)
	}
}
