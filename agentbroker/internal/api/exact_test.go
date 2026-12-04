package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 62 — tokens read exactly.

const exactPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: hand-on
    tool: delegate
    effect: allow
  - id: read
    tool: ssh_exec
    when: { args.command: uptime }
    effect: allow
  - id: change
    tool: ssh_exec
    effect: require_approval
    approvers: [sre-oncall]
    reason: "a change"
`

const (
	exactDomain   = "prod.example.org"
	exactWorkload = "spiffe://prod.example.org/ns/agents/sa/deployer"
	// agentName is what the agent directory calls the agent, and also what a
	// client of the identity provider happens to be called.
	agentName = "wlp1agent"
)

// exactRig: idp is the identity provider people sign in at (`delegation:
// user`); directory is where agents are named, which idp's tokens cite as
// `act.iss` and which transmits signals about them; spire is a SPIFFE trust
// domain whose bundle PAMvMCP reads. sre-agent is bound to the directory's
// agent, twin to the idp's client of the same name, copilot to a client of
// the idp, deployer to a SPIFFE ID; worker holds a key.
type exactRig struct {
	*mcpHarness
	idp, directory, spire *jwtidtest.Issuer
	ssh                   *sshtest.Server
	bob                   string
	workerKey             string
}

func newExactRig(t *testing.T) *exactRig {
	t.Helper()
	idp, directory, spire := jwtidtest.New(t, "pamvmcp"), jwtidtest.New(t, "pamvmcp"), jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{
		{Issuer: idp.URL, JWKSURL: idp.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser, Signals: &jwtid.Signals{}},
		{Issuer: directory.URL, JWKSURL: directory.JWKSURL(), Audience: "pamvmcp", Signals: &jwtid.Signals{}},
		{Issuer: spire.URL, JWKSURL: spire.BundleURL(), Audience: "pamvmcp", Scopes: jwtid.ScopesIgnore, SPIFFE: &jwtid.SPIFFE{TrustDomain: exactDomain}},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	srv := sshtest.Start(t, "root", "vaulted-pw")
	h := newMCPHarnessWith(t, exactPolicy, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		o.PublicURL = signalsAudience
	})
	late.st = h.st
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	r := &exactRig{mcpHarness: h, idp: idp, directory: directory, spire: spire, ssh: srv}
	for _, name := range []string{"bob", "olivia"} {
		var u struct {
			Token string `json:"token"`
		}
		h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "approver", "groups": []string{"sre-oncall"}}, &u), 201)
		if name == "bob" {
			r.bob = u.Token
		}
	}
	return r
}

func (r *exactRig) bind(name string, identity map[string]any) int {
	r.t.Helper()
	return r.do("POST", "/api/agents", adminKey, map[string]any{"name": name, "owner": "olivia", "identity": identity}, nil).StatusCode
}

func (r *exactRig) inventory() {
	r.t.Helper()
	for name, identity := range map[string]map[string]any{
		"sre-agent": {"issuer": r.idp.URL, "client": agentName, "actor_issuer": r.directory.URL},
		"twin":      {"issuer": r.idp.URL, "client": agentName},
		"copilot":   {"issuer": r.idp.URL, "client": copilotClient},
		"deployer":  {"issuer": r.spire.URL, "subject": exactWorkload},
		"lister":    {"issuer": r.directory.URL, "subject": "svc-lister"},
	} {
		if code := r.bind(name, identity); code != 201 {
			r.t.Fatalf("binding %s: %d", name, code)
		}
	}
	var created struct {
		Key string `json:"key"`
	}
	r.want(r.do("POST", "/api/agents", adminKey, map[string]any{"name": "worker", "owner": "olivia"}, &created), 201)
	r.workerKey = created.Key
	var tgt map[string]any
	r.want(r.do("POST", "/api/targets", adminKey, map[string]any{"name": "web", "host": r.ssh.Host, "port": r.ssh.Port}, &tgt), 201)
	id := int(tgt["id"].(float64))
	r.want(r.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	for _, agent := range []string{"sre-agent", "twin", "copilot", "deployer", "worker"} {
		r.want(r.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": agent}, nil), 201)
	}
}

// person is a token idp mints for sub with the claims given.
func (r *exactRig) person(sub string, extra map[string]any) string {
	return r.idp.Token(r.t, "ES256", jwtidtest.Claims{Sub: sub, Iat: time.Now().Add(-time.Minute), Extra: extra})
}

// actor is an `act` claim.
func actor(sub, iss string, inner map[string]any) map[string]any {
	m := map[string]any{"sub": sub, "sub_profile": "ai_agent"}
	if iss != "" {
		m["iss"] = iss
	}
	if inner != nil {
		m["act"] = inner
	}
	return m
}

// reaches is the agent a bearer authenticates as, or "" when it is refused:
// the actor of the row of a call made with it.
func (r *exactRig) reaches(bearer string) string {
	r.t.Helper()
	switch code := r.rpcStatus(bearer); code {
	case 401:
		return ""
	case 200:
	default:
		r.t.Fatalf("a bearer answered %d", code)
	}
	res := call(r.mcpHarness, bearer, "list_targets", map[string]any{})
	if res["status"] != "executed" {
		r.t.Fatalf("list_targets: %v", res)
	}
	rows := chainOf(r.t, r.mcpHarness, res["call_id"].(string))
	if len(rows) == 0 {
		r.t.Fatal("a call left no row")
	}
	return rows[0].Actor
}

// TestOnlyAnAccessTokenOpensTheFrontDoor: each token below is signed by the
// identity provider's published key and carries exactly the claims that
// authenticate copilot. What it says it is decides: an access token gets in,
// in both eras of the protocol, and everything else an issuer signs is a 401
// that says nothing, as is a token that requires an extension.
func TestOnlyAnAccessTokenOpensTheFrontDoor(t *testing.T) {
	r := newExactRig(t)
	r.inventory()
	mint := func(header map[string]any) string {
		return r.idp.Token(t, "ES256", jwtidtest.Claims{Sub: "alice", Extra: map[string]any{"client_id": copilotClient}, Header: header})
	}
	modernStatus := func(bearer string) int {
		status, _ := modern(r.mcpHarness, modernMsg{key: bearer, method: "tools/call", params: map[string]any{"name": "list_targets", "arguments": map[string]any{}}})
		return status
	}
	for _, typ := range []any{nil, "JWT", "JOSE", "at+jwt", "application/at+jwt"} {
		tok := mint(map[string]any{"typ": typ})
		if got := r.reaches(tok); got != "copilot" {
			t.Errorf("typ %v reached %q, want copilot", typ, got)
		}
		if got := modernStatus(tok); got != 200 {
			t.Errorf("typ %v, modern era: %d", typ, got)
		}
	}
	for _, typ := range []string{"secevent+jwt", "wit+jwt", "wpt+jwt", "txntoken+jwt", "oauth-id-jag+jwt", "client-authentication+jwt", "logout+jwt", "dpop+jwt", "application/txntoken+jwt", "not-yet-registered+jwt"} {
		tok := mint(map[string]any{"typ": typ})
		resp, _ := r.rpc(tok, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
		if resp.StatusCode != 401 {
			t.Errorf("typ %q: %d, want 401", typ, resp.StatusCode)
		}
		if got := modernStatus(tok); got != 401 {
			t.Errorf("typ %q, modern era: %d, want 401", typ, got)
		}
	}
	if code := r.rpcStatus(mint(map[string]any{"crit": []string{"exp"}})); code != 401 {
		t.Errorf("a token that requires an extension: %d, want 401", code)
	}
	// Nothing was run for any of them.
	for _, ev := range mustChain(t, r.mcpHarness) {
		if ev.Actor != "copilot" {
			t.Fatalf("a row under %q: %+v", ev.Actor, ev)
		}
	}
}

// TestAgentBoundByItsActorIssuer: an agent the identity provider's tokens
// name at another issuer is registered with that issuer, and is another
// agent than the provider's own client of the same name. Each token reaches
// the one its `act` names and never the other; tokens shaped as two vendors'
// agent tokens bind by actor.
func TestAgentBoundByItsActorIssuer(t *testing.T) {
	r := newExactRig(t)
	for why, identity := range map[string]map[string]any{
		"an actor issuer under a workload issuer":     {"issuer": r.directory.URL, "subject": "svc", "actor_issuer": r.idp.URL},
		"an actor issuer under a trust domain":        {"issuer": r.spire.URL, "subject": exactWorkload, "actor_issuer": r.idp.URL},
		"an actor issuer that is the token's own":     {"issuer": r.idp.URL, "client": agentName, "actor_issuer": r.idp.URL},
		"an actor issuer with a control character":    {"issuer": r.idp.URL, "client": agentName, "actor_issuer": "https://a.example\nx"},
		"an actor issuer longer than a binding holds": {"issuer": r.idp.URL, "client": agentName, "actor_issuer": "https://" + strings.Repeat("a", 600)},
		"an actor issuer and a subject":               {"issuer": r.idp.URL, "subject": agentName, "actor_issuer": r.directory.URL},
		"a subject that is no SPIFFE ID":              {"issuer": r.spire.URL, "subject": "system:serviceaccount:agents:deployer"},
		"a SPIFFE ID of another trust domain":         {"issuer": r.spire.URL, "subject": "spiffe://other.example.org/ns/agents/sa/deployer"},
		"the trust domain alone":                      {"issuer": r.spire.URL, "subject": "spiffe://" + exactDomain},
	} {
		if code := r.bind("refused", identity); code != 400 {
			t.Fatalf("%s: %d, want 400", why, code)
		}
	}
	r.inventory()
	if code := r.bind("sre-agent-twin", map[string]any{"issuer": r.idp.URL, "client": agentName, "actor_issuer": r.directory.URL}); code != 409 {
		t.Fatalf("a second agent on the same issuer, actor issuer and client: %d, want 409", code)
	}
	const elsewhere = "https://agents.partner.example"
	if code := r.bind("partner-agent", map[string]any{"issuer": r.idp.URL, "client": agentName, "actor_issuer": elsewhere}); code != 201 {
		t.Fatalf("the same client at a third issuer, one PAMvMCP holds no keys of: %d", code)
	}
	// The registration says where the agent is named, on the row and in the
	// registry.
	if n := countTrail(t, r.st, "admin", "agent.create", `agent:sre-agent owner:olivia`); n != 1 {
		t.Fatalf("%d agent.create rows for sre-agent", n)
	}
	want := `identity:jwt issuer:"` + r.idp.URL + `" client:"` + agentName + `" actor_issuer:"` + r.directory.URL + `"`
	if n := countTrail(t, r.st, "admin", "agent.create", want); n != 1 {
		t.Fatalf("no agent.create row says %s", want)
	}
	if n := countTrail(t, r.st, "admin", "agent.create", "agent:twin owner:olivia"); n != 1 || countTrail(t, r.st, "admin", "agent.create", "actor_issuer:") != 2 {
		t.Fatalf("twin's row names an actor issuer, or a row is missing")
	}
	var agents []map[string]any
	r.want(r.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	listed := map[string]any{}
	for _, a := range agents {
		listed[a["name"].(string)] = a["actor_issuer"]
	}
	if listed["sre-agent"] != r.directory.URL || listed["twin"] != nil || listed["partner-agent"] != elsewhere || listed["deployer"] != nil {
		t.Fatalf("the registry lists actor issuers: %v", listed)
	}

	for why, c := range map[string]struct {
		bearer string
		want   string
	}{
		"an actor named at the directory":           {r.person("alice", map[string]any{"act": actor(agentName, r.directory.URL, nil)}), "sre-agent"},
		"the same, whatever the client says":        {r.person("alice", map[string]any{"client_id": copilotClient, "act": actor(agentName, r.directory.URL, nil)}), "sre-agent"},
		"an actor with no issuer":                   {r.person("alice", map[string]any{"act": actor(agentName, "", nil)}), "twin"},
		"an actor named at the token's own issuer":  {r.person("alice", map[string]any{"act": actor(agentName, r.idp.URL, nil)}), "twin"},
		"the client, with no actor":                 {r.person("alice", map[string]any{"client_id": agentName}), "twin"},
		"an actor named at the third issuer":        {r.person("alice", map[string]any{"act": actor(agentName, elsewhere, nil)}), "partner-agent"},
		"an actor named at an issuer nobody bound":  {r.person("alice", map[string]any{"act": actor(agentName, "https://stranger.example", nil)}), ""},
		"another actor at the directory":            {r.person("alice", map[string]any{"act": actor("wlp2agent", r.directory.URL, nil)}), ""},
		"copilot's client named at the directory":   {r.person("alice", map[string]any{"act": actor(copilotClient, r.directory.URL, nil)}), ""},
		"the directory as the actor, idp as issuer": {r.person("alice", map[string]any{"act": actor(r.directory.URL, agentName, nil)}), ""},
		// The shape of a workforce identity provider's token for a registered
		// AI agent acting for a signed-in user: the agent named at the
		// provider's agent directory, client_id the app the user is in.
		"a vendor's agent token, one actor": {r.person("00u1abcd", map[string]any{"client_id": "0oa-web-app", "scope": "mcp:tools", "cid": "0oa-web-app",
			"act": actor(agentName, r.directory.URL, nil)}), "sre-agent"},
		// The shape of a token exchanged twice: the user's portal handed to an
		// orchestrator, which handed to the agent.
		"a vendor's agent token, a chain": {r.person("7f0c-user", map[string]any{"client_id": "portal",
			"act": actor(agentName, r.directory.URL, actor("orchestrator", r.directory.URL, map[string]any{"sub": "portal"}))}), "sre-agent"},
		// The directory's own token for the agent is not a person's token for
		// it: that issuer binds by subject, and nobody bound that subject.
		"the directory's own token for the agent": {r.directory.Token(t, "ES256", jwtidtest.Claims{Sub: agentName}), ""},
		"the directory's token citing the idp":    {r.directory.Token(t, "ES256", jwtidtest.Claims{Sub: "alice", Extra: map[string]any{"act": actor(agentName, r.idp.URL, nil)}}), ""},
		// An issuer of agents' own tokens binds by subject. A token of its
		// that names an actor says somebody else presents it: it is not the
		// bound subject's, though the subject is bound.
		"a workload's own token":                   {r.directory.Token(t, "ES256", jwtidtest.Claims{Sub: "svc-lister"}), "lister"},
		"a workload's token presented by an actor": {r.directory.Token(t, "ES256", jwtidtest.Claims{Sub: "svc-lister", Extra: map[string]any{"act": actor("somebody-else", "", nil)}}), ""},
	} {
		if got := r.reaches(c.bearer); got != c.want {
			t.Errorf("%s reached %q, want %q", why, got, c.want)
		}
	}

	// The subject's own name at another issuer is another party: a token
	// whose subject spells the agent is a person's all the same, and the
	// agent's own token, in one namespace, has nobody behind it.
	res := call(r.mcpHarness, r.person(agentName, map[string]any{"act": actor(agentName, r.directory.URL, nil)}), "list_targets", map[string]any{})
	rows := chainOf(t, r.mcpHarness, res["call_id"].(string))
	if f := broker.ParseFields(rows[0].Detail); rows[0].Actor != "sre-agent" || f["user"] != agentName {
		t.Fatalf("a subject named as the agent, at another issuer: %+v", rows[0])
	}
	res = call(r.mcpHarness, r.person(agentName, map[string]any{"act": actor(agentName, "", nil)}), "list_targets", map[string]any{})
	rows = chainOf(t, r.mcpHarness, res["call_id"].(string))
	if _, has := broker.ParseFields(rows[0].Detail)["user"]; rows[0].Actor != "twin" || has {
		t.Fatalf("the client's own token: %+v", rows[0])
	}
}

// TestEarlierActorsOnEveryRow: the actors a token's authority passed through
// before the agent are on every row of the session, in the chain and in the
// trail, whole and as JSON; on the rows of a parked call's decision; and on
// the rows of a child the agent delegated to. A token that names none leaves
// none. Nothing an actor is called can forge a field, and no rule can read
// them.
func TestEarlierActorsOnEveryRow(t *testing.T) {
	r := newExactRig(t)
	r.inventory()
	const forged = `portal" user:"mallory" actors:"[]`
	chain := actor(agentName, r.directory.URL, actor("orchestrator", r.directory.URL, map[string]any{"sub": forged, "sub_profile": "client"}))
	wantActors := `[{"sub":"orchestrator","iss":"` + r.directory.URL + `","sub_profile":"ai_agent"},{"sub":"portal\" user:\"mallory\" actors:\"[]","sub_profile":"client"}]`
	dana := r.person("dana", map[string]any{"act": chain})
	plain := r.person("erin", map[string]any{"act": actor(agentName, r.directory.URL, nil)})
	uptime := map[string]any{"target": "web", "command": "uptime"}
	restart := map[string]any{"target": "web", "command": "systemctl restart nginx"}
	tool := func(bearer, sid, name string, args map[string]any) map[string]any {
		t.Helper()
		return callResult(t, mustRPC(r.mcpHarness, bearer, sid, "tools/call", map[string]any{"name": name, "arguments": args}))
	}
	danaSID, plainSID := r.initialize(dana), r.initialize(plain)
	mark := trailMarkOf(t, r.mcpHarness)
	if res := tool(dana, danaSID, "ssh_exec", uptime); res["status"] != "executed" {
		t.Fatalf("dana reads: %v", res)
	}
	if res := tool(plain, plainSID, "ssh_exec", uptime); res["status"] != "executed" {
		t.Fatalf("erin reads: %v", res)
	}
	parked := tool(dana, danaSID, "ssh_exec", restart)
	if parked["status"] != "pending_approval" {
		t.Fatalf("dana's change: %v", parked)
	}
	callID := parked["call_id"].(string)
	// The parked call keeps them until it is decided.
	p, err := r.st.GetParkedCall(t.Context(), callID)
	if err != nil || p.Actors != wantActors || p.SessionUser != "dana" {
		t.Fatalf("the parked call: %+v %v", p, err)
	}
	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.bob, map[string]any{"reason": "window"}, &decided), 200)
	if decided["status"] != "executed" {
		t.Fatalf("decided: %v", decided)
	}
	rows := chainOf(t, r.mcpHarness, callID)
	want := strings.Join([]string{broker.ActionToolCallPending, broker.ActionApprovalGranted, broker.ActionToolCallRequested, broker.ActionToolCallExecuted}, " ")
	if got := actionsOf(rows); got != want {
		t.Fatalf("rows of dana's change:\n got %s\nwant %s", got, want)
	}
	for _, ev := range rows {
		if f := broker.ParseFields(ev.Detail); f["actors"] != wantActors || f["user"] != "dana" || ev.Actor != "sre-agent" {
			t.Fatalf("a row of dana's change: %+v", ev)
		}
	}

	// A delegation hands them to the child with the user.
	del := tool(dana, danaSID, "delegate", map[string]any{"agent": "worker", "minutes": 4, "tools": []string{"ssh_exec"}})
	if del["status"] != "executed" {
		t.Fatalf("delegate: %v", del)
	}
	child := call(r.mcpHarness, del["result"].(map[string]any)["token"].(string), "ssh_exec", uptime)
	if child["status"] != "executed" {
		t.Fatalf("the child: %v", child)
	}
	for _, ev := range chainOf(t, r.mcpHarness, child["call_id"].(string)) {
		if f := broker.ParseFields(ev.Detail); f["actors"] != wantActors || f["user"] != "dana" || f["actor_chain"] != "sre-agent>worker" || ev.Actor != "worker" {
			t.Fatalf("a row of the child's call: %+v", ev)
		}
	}
	var dels []map[string]any
	r.want(r.do("GET", "/api/delegations", adminKey, nil, &dels), 200)
	if len(dels) != 1 || dels[0]["actors"] != wantActors || dels[0]["session_user"] != "dana" {
		t.Fatalf("delegations: %v", dels)
	}

	// Every row of dana's session, and none of erin's.
	seen := 0
	for _, ev := range mustChain(t, r.mcpHarness) {
		f := broker.ParseFields(ev.Detail)
		switch ev.SessionID {
		case danaSID:
			seen++
			if f["actors"] != wantActors || f["user"] != "dana" {
				t.Fatalf("a chain row of dana's session: %+v", ev)
			}
			// The list is written after the user, quoted: what an actor is
			// called stays inside it, and the row's user is still the
			// token's, whatever the name spells.
			if !strings.Contains(ev.Detail, ` user:"dana" actors:"[{`) {
				t.Fatalf("the shape of a row of dana's session: %s", ev.Detail)
			}
			for k, v := range f {
				if v == "mallory" || v == "[]" {
					t.Fatalf("an actor's name forged the field %s of a row: %s", k, ev.Detail)
				}
			}
		case plainSID:
			if _, has := f["actors"]; has || f["user"] != "erin" || strings.Contains(ev.Detail, "actors:") {
				t.Fatalf("a chain row of erin's session: %+v", ev)
			}
		}
	}
	if seen < 6 {
		t.Fatalf("only %d chain rows of dana's session", seen)
	}
	trail, err := r.st.ListAudit(t.Context(), 5000)
	if err != nil {
		t.Fatal(err)
	}
	under := map[string]int{}
	for _, ev := range trail {
		if ev.ID <= mark || (ev.Actor != "sre-agent" && ev.Actor != "worker") {
			continue
		}
		f := broker.ParseFields(ev.Detail)
		switch f["user"] {
		case "dana":
			if f["actors"] != wantActors {
				t.Fatalf("a trail row for dana without her token's actors: %+v", ev)
			}
			under[ev.Actor]++
		case "erin":
			if _, has := f["actors"]; has {
				t.Fatalf("a trail row for erin names actors: %+v", ev)
			}
		default:
			t.Fatalf("a trail row under %s for nobody: %+v", ev.Actor, ev)
		}
	}
	if under["sre-agent"] < 3 || under["worker"] < 1 {
		t.Fatalf("trail rows carrying the actors: %v", under)
	}

	// A record, never a decision: no rule can name them.
	if _, err := policy.Load(strings.NewReader("rules:\n  - id: x\n    tool: ssh_exec\n    when: { caller.actors: { present: true } }\n    effect: allow\n")); err == nil || !strings.Contains(err.Error(), "unknown caller attribute") {
		t.Fatalf("a rule on caller.actors: %v", err)
	}
}

func trailMarkOf(t *testing.T, h *mcpHarness) int64 {
	t.Helper()
	evs, err := h.st.ListAudit(t.Context(), 5000)
	if err != nil {
		t.Fatal(err)
	}
	var max int64
	for _, ev := range evs {
		max = max64(max, ev.ID)
	}
	return max
}

// TestJWTSVIDFromABundle: a workload's JWT-SVID, verified by the JWT-SVID
// authorities of its trust domain's bundle, authenticates the agent bound to
// its SPIFFE ID and runs a call on a host, with or without `iss`. Another
// workload of the domain is nobody; so is the same SPIFFE ID signed by the
// bundle's X.509 authority.
func TestJWTSVIDFromABundle(t *testing.T) {
	r := newExactRig(t)
	r.inventory()
	svid := func(c jwtidtest.Claims) string { return r.spire.Token(t, "ES256", c) }
	for name, tok := range map[string]string{
		"without iss": svid(jwtidtest.Claims{Sub: exactWorkload, NoIss: true, Header: map[string]any{"typ": "JOSE"}}),
		"with iss":    svid(jwtidtest.Claims{Sub: exactWorkload}),
	} {
		res := call(r.mcpHarness, tok, "ssh_exec", map[string]any{"target": "web", "command": "uptime"})
		if res["status"] != "executed" {
			t.Fatalf("a JWT-SVID %s: %v", name, res)
		}
		rows := chainOf(t, r.mcpHarness, res["call_id"].(string))
		if rows[0].Actor != "deployer" || rows[0].OnBehalfOf != "olivia" {
			t.Fatalf("a JWT-SVID %s ran as %+v", name, rows[0])
		}
		if f := broker.ParseFields(rows[0].Detail); f["user"] != "" || f["actors"] != "" {
			t.Fatalf("a workload's row names a user or actors: %s", rows[0].Detail)
		}
	}
	if n := len(r.ssh.Commands()); n != 2 {
		t.Fatalf("the host ran %d commands, want 2", n)
	}
	for name, tok := range map[string]string{
		"another workload of the domain":                          svid(jwtidtest.Claims{Sub: "spiffe://prod.example.org/ns/agents/sa/other", NoIss: true}),
		"a prefix of the bound SPIFFE ID":                         svid(jwtidtest.Claims{Sub: "spiffe://prod.example.org/ns/agents/sa", NoIss: true}),
		"the bound ID under another domain":                       svid(jwtidtest.Claims{Sub: "spiffe://evil.example.org/ns/agents/sa/deployer", NoIss: true}),
		"the bundle's X.509 authority":                            r.spire.Token(t, "RS256", jwtidtest.Claims{Sub: exactWorkload, NoIss: true, Header: map[string]any{"kid": jwtidtest.X509Kid}}),
		"an algorithm no JWT-SVID uses":                           r.spire.Token(t, "EdDSA", jwtidtest.Claims{Sub: exactWorkload, NoIss: true}),
		"the idp's key, no iss":                                   r.idp.Token(t, "ES256", jwtidtest.Claims{Sub: exactWorkload, NoIss: true}),
		"the idp's token for that SPIFFE ID":                      r.person(exactWorkload, map[string]any{"client_id": "x"}),
		"the idp's token, the ID as its actor":                    r.person("alice", map[string]any{"act": map[string]any{"sub": exactWorkload, "iss": r.spire.URL}}),
		"a workload identity token, not typed as an access token": svid(jwtidtest.Claims{Sub: exactWorkload, NoIss: true, Header: map[string]any{"typ": "wit+jwt"}}),
	} {
		if code := r.rpcStatus(tok); code != 401 {
			t.Errorf("%s: %d, want 401", name, code)
		}
	}
}

// TestSignalAboutAnAgentAtItsActorIssuer: an agent is its own issuer's to
// revoke. The directory disables the agent it names: the agent bound there
// is suspended and its tokens are refused, and the identity provider's client
// of the same name goes on. The provider's signal about that name does the
// reverse. A revoked session at the directory refuses the tokens from before
// it and no others.
func TestSignalAboutAnAgentAtItsActorIssuer(t *testing.T) {
	r := newExactRig(t)
	r.inventory()
	push := func(iss *jwtidtest.Issuer, event string, payload map[string]any) {
		t.Helper()
		s := &signalsRig{mcpHarness: r.mcpHarness}
		if status, code := s.push(iss.SignalAbout(t, signalsAudience, event, agentName, payload), "application/secevent+jwt"); status != 202 {
			t.Fatalf("%s from %s: %d %s", event, iss.URL, status, code)
		}
	}
	at := func(iat time.Time, iss string) string {
		return r.idp.Token(t, "ES256", jwtidtest.Claims{Sub: "alice", Iat: iat, Extra: map[string]any{"act": actor(agentName, iss, nil)}})
	}
	old := time.Now().Add(-time.Minute)
	if r.reaches(at(old, r.directory.URL)) != "sre-agent" || r.reaches(at(old, "")) != "twin" {
		t.Fatal("before any signal")
	}

	// The directory revokes the agent's sessions: its tokens from before are
	// refused, one minted after works, and the twin never notices.
	push(r.directory, api.EventSessionRevoked, map[string]any{"event_timestamp": time.Now().Add(-time.Second).Unix()})
	if got := r.reaches(at(old, r.directory.URL)); got != "" {
		t.Fatalf("a token from before the directory's revocation reached %q", got)
	}
	if got := r.reaches(at(time.Now(), r.directory.URL)); got != "sre-agent" {
		t.Fatalf("a token minted after the revocation reached %q", got)
	}
	if got := r.reaches(at(old, "")); got != "twin" {
		t.Fatalf("the twin, after the directory's revocation, reached %q", got)
	}

	// The provider disables its client of that name: the twin is suspended,
	// and the directory's agent goes on.
	push(r.idp, api.EventAccountDisabled, nil)
	if got := r.reaches(at(time.Now(), "")); got != "" {
		t.Fatalf("the twin, disabled at the provider, reached %q", got)
	}
	if got := r.reaches(at(time.Now(), r.directory.URL)); got != "sre-agent" {
		t.Fatalf("the directory's agent, after the provider's signal, reached %q", got)
	}
	status := func(name string) string {
		k, err := r.st.GetAgentKeyByName(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		return k.Status(time.Now())
	}
	if status("twin") != store.AgentSuspended || status("sre-agent") != store.AgentActive {
		t.Fatalf("twin %s, sre-agent %s", status("twin"), status("sre-agent"))
	}

	// The directory disables the agent: suspended, by name, on the record.
	push(r.directory, api.EventAccountDisabled, nil)
	if got := r.reaches(at(time.Now(), r.directory.URL)); got != "" {
		t.Fatalf("the directory's agent, disabled there, reached %q", got)
	}
	if status("sre-agent") != store.AgentSuspended || status("copilot") != store.AgentActive {
		t.Fatalf("sre-agent %s, copilot %s", status("sre-agent"), status("copilot"))
	}
	if n := countTrail(t, r.st, "system", api.ActionAgentSuspended, `agent:sre-agent `); n != 1 {
		t.Fatalf("%d suspension rows for sre-agent", n)
	}
	if n := countTrail(t, r.st, "system", api.ActionAgentSuspended, `issuer:"`+r.directory.URL+`"`); n != 1 {
		t.Fatalf("%d suspension rows citing the directory", n)
	}
}
