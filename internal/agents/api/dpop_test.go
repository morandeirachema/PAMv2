package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/dpop"
	"github.com/morandeirachema/pamv2/internal/agents/dpop/dpoptest"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid"
	"github.com/morandeirachema/pamv2/internal/agents/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/alert"
)

// Phase 65 — credentials that are not bearers.

const proofPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: hand-on
    tool: delegate
    effect: allow
  - id: db-needs-a-human
    tool: list_credentials
    when: { caller.proof: dpop, args.target: db-01 }
    effect: require_approval
    approvers: [sre]
  - id: proven-only
    tool: list_credentials
    when: { caller.proof: dpop }
    effect: allow
`

// sent is one request to the front door with the credential presented the
// way the test says: its scheme, and the DPoP headers beside it.
type sent struct {
	scheme, credential string
	proofs             []string
	session            string
	method             string
	params             any
	httpMethod, path   string // POST /mcp unless set
	host               string // the Host header, the server's own unless set
}

// send returns the status, the decoded JSON-RPC answer of a 200, the session
// the answer opened, and the body.
func (h *mcpHarness) send(m sent) (int, map[string]any, string, string) {
	h.t.Helper()
	if m.method == "" {
		m.method = "initialize"
		m.params = map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "prover", "version": "1"}}
	}
	if m.httpMethod == "" {
		m.httpMethod, m.path = "POST", "/mcp"
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": m.method, "params": m.params})
	req, _ := http.NewRequest(m.httpMethod, h.srv.URL+m.path, bytes.NewReader(body))
	req.Header.Set("Authorization", m.scheme+" "+m.credential)
	if m.host != "" {
		req.Host = m.host
	}
	for _, p := range m.proofs {
		req.Header.Add("DPoP", p)
	}
	if m.session != "" {
		req.Header.Set("Mcp-Session-Id", m.session)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if resp.StatusCode == 200 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, out, resp.Header.Get("Mcp-Session-Id"), string(raw)
}

func (h *mcpHarness) door() string { return h.srv.URL + "/mcp" }

// TestKeyAgentBoundToAProofKey: an agent key registered with a proof key is
// accepted only with a proof of that key, made for this request, once. The
// copied key alone, the key as a bearer, another key's proof, a proof for
// another method, URL or credential, a stale one, and the same proof twice
// are each the opaque 401 a bad key gets, and the trail says a bound
// credential arrived without its key. An agent that is not bound is a bearer
// as before, and policy can tell the two apart.
func TestKeyAgentBoundToAProofKey(t *testing.T) {
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, proofPolicy, func(o *api.Options) { o.Alerts = rec })
	key, other := dpoptest.New(t), dpoptest.NewEd(t)
	create := func(name string, bind map[string]any) (int, map[string]any) {
		var out map[string]any
		resp := h.do("POST", "/api/agents", adminKey, map[string]any{"name": name, "owner": "alice", "dpop": bind}, &out)
		return resp.StatusCode, out
	}
	withD := key.JWK()
	withD["d"] = "c2VjcmV0"
	for why, bind := range map[string]map[string]any{
		"required, and no key":         {"required": true},
		"a thumbprint that is not one": {"required": true, "jkt": "not-a-thumbprint"},
		"a private key":                {"required": true, "jwk": withD},
		"a key that is none":           {"required": true, "jwk": map[string]any{"kty": "oct", "k": "c2VjcmV0"}},
		"a thumbprint of another key":  {"required": true, "jwk": key.JWK(), "jkt": other.Thumbprint()},
		"a key, and not required":      {"jkt": key.Thumbprint()},
	} {
		if code, out := create("refused", bind); code != 400 {
			t.Fatalf("%s: %d %v, want 400", why, code, out)
		}
	}
	code, created := create("prover", map[string]any{"required": true, "jwk": key.JWK()})
	agent, _ := created["agent"].(map[string]any)
	if code != 201 || agent["dpop_required"] != true || agent["dpop_jkt"] != key.Thumbprint() {
		t.Fatalf("the bound agent: %d %v", code, created)
	}
	secret := created["key"].(string)
	if n := countTrail(t, h.st, "admin", "agent.create", "agent:prover owner:alice"); n != 1 || countTrail(t, h.st, "admin", "agent.create", "identity:key dpop:required jkt:"+key.Thumbprint()) != 1 {
		t.Fatal("the registration does not say the agent is bound to a key")
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", targetNamed(t, h, "web-01")), adminKey, map[string]any{"agent": "prover"}, nil), 201)
	proof := func(o dpoptest.Options) []string { return []string{key.Proof("POST", h.door(), secret, o)} }

	// The agent, with its key: a session, and a call a rule keeps for proven
	// callers. Every request carries a proof of its own.
	status, _, sid, body := h.send(sent{scheme: "DPoP", credential: secret, proofs: proof(dpoptest.Options{})})
	if status != 200 || sid == "" {
		t.Fatalf("the agent with its proof: %d %s", status, body)
	}
	status, out, _, body := h.send(sent{scheme: "DPoP", credential: secret, proofs: proof(dpoptest.Options{}), session: sid,
		method: "tools/call", params: map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}}})
	if status != 200 {
		t.Fatalf("a call with a proof: %d %s", status, body)
	}
	res := callResult(t, out)
	if res["status"] != "executed" || res["rule_id"] != "proven-only" {
		t.Fatalf("a proven call: %v", res)
	}
	for _, ev := range chainOf(t, h, res["call_id"].(string)) {
		if broker.ParseFields(ev.Detail)["proof"] != "dpop" {
			t.Fatalf("a row of a proven call does not say so: %s", ev.Detail)
		}
	}
	// The stateless revision: the same, request by request.
	if status, body := modernProven(h, "DPoP", secret, proof(dpoptest.Options{})); status != 200 {
		t.Fatalf("a modern request with a proof: %d %s", status, body)
	}
	if status, _ := modernProven(h, "Bearer", secret, nil); status != 401 {
		t.Fatalf("a modern request with the key alone: %d", status)
	}

	// Everything else is refused, and tells the caller nothing.
	used := proof(dpoptest.Options{})
	if status, _, _, _ := h.send(sent{scheme: "DPoP", credential: secret, proofs: used}); status != 200 {
		t.Fatal("a fresh proof")
	}
	for why, m := range map[string]sent{
		"the key alone, as a bearer":                {scheme: "Bearer", credential: secret},
		"the key as a bearer, with a proof":         {scheme: "Bearer", credential: secret, proofs: proof(dpoptest.Options{})},
		"no proof":                                  {scheme: "DPoP", credential: secret},
		"two proofs":                                {scheme: "DPoP", credential: secret, proofs: append(proof(dpoptest.Options{}), proof(dpoptest.Options{})...)},
		"the same proof again":                      {scheme: "DPoP", credential: secret, proofs: used},
		"another key's proof":                       {scheme: "DPoP", credential: secret, proofs: []string{other.Proof("POST", h.door(), secret, dpoptest.Options{})}},
		"a proof forged for the agent's public key": {scheme: "DPoP", credential: secret, proofs: proof(dpoptest.Options{SignWith: other})},
		"a proof for another method":                {scheme: "DPoP", credential: secret, proofs: []string{key.Proof("GET", h.door(), secret, dpoptest.Options{})}},
		"a proof for another path":                  {scheme: "DPoP", credential: secret, proofs: []string{key.Proof("POST", h.srv.URL+"/admin/mcp", secret, dpoptest.Options{})}},
		"a proof for another server":                {scheme: "DPoP", credential: secret, proofs: []string{key.Proof("POST", "https://elsewhere.example/mcp", secret, dpoptest.Options{})}},
		"a proof for another credential":            {scheme: "DPoP", credential: secret, proofs: []string{key.Proof("POST", h.door(), h.botKey, dpoptest.Options{})}},
		"a proof with no credential hash":           {scheme: "DPoP", credential: secret, proofs: proof(dpoptest.Options{NoATH: true})},
		"a stale proof":                             {scheme: "DPoP", credential: secret, proofs: proof(dpoptest.Options{At: time.Now().Add(-dpop.Window - 5*time.Second)})},
		"a proof from the future":                   {scheme: "DPoP", credential: secret, proofs: proof(dpoptest.Options{At: time.Now().Add(dpop.Skew + 5*time.Second)})},
		"an access token dressed as a proof":        {scheme: "DPoP", credential: secret, proofs: proof(dpoptest.Options{Typ: "at+jwt"})},
		"a session of the agent's, without a proof": {scheme: "Bearer", credential: secret, session: sid, method: "tools/list"},
	} {
		status, _, _, body := h.send(m)
		if status != 401 || strings.TrimSpace(body) != `{"error":"unauthorized"}` {
			t.Errorf("%s: %d %s, want the opaque 401", why, status, body)
		}
	}
	// One row and one alert a minute for the agent, whatever the number of
	// refusals: under the agent whose credential it is, with the reason.
	if n := trailCount(t, h, store.ActionProofRefused, ""); n != 1 || countTrail(t, h.st, "prover", store.ActionProofRefused, `owner:"alice" ip:`) != 1 ||
		countTrail(t, h.st, "prover", store.ActionProofRefused, `reason:"a credential bound to a key was presented as a bearer"`) != 1 {
		t.Fatalf("%d refusal rows, want one, under the agent, saying why the first was refused", n)
	}
	alerted := 0
	for done := false; !done; {
		select {
		case ev := <-rec.Events:
			if ev.Type == store.ActionProofRefused && ev.Actor == "prover" {
				alerted++
			}
		default:
			done = true
		}
	}
	if alerted != 1 {
		t.Fatalf("%d alerts for the refusals", alerted)
	}
	// After all of it the agent still works: nothing a stranger did spent
	// anything of the agent's.
	if status, _, _, body := h.send(sent{scheme: "DPoP", credential: secret, proofs: proof(dpoptest.Options{})}); status != 200 {
		t.Fatalf("the agent after the refusals: %d %s", status, body)
	}

	// An agent that is not bound is a bearer as before, a stray DPoP header
	// changes nothing, the DPoP scheme is not its, and policy sees no proof.
	if status, _, _, _ := h.send(sent{scheme: "Bearer", credential: h.botKey}); status != 200 {
		t.Fatal("a bearer agent")
	}
	if status, _, _, _ := h.send(sent{scheme: "Bearer", credential: h.botKey, proofs: []string{other.Proof("POST", h.door(), h.botKey, dpoptest.Options{})}}); status != 200 {
		t.Fatal("a bearer agent with a stray proof")
	}
	if status, _, _, _ := h.send(sent{scheme: "DPoP", credential: h.botKey, proofs: []string{other.Proof("POST", h.door(), h.botKey, dpoptest.Options{})}}); status != 401 {
		t.Fatal("a credential bound to no key was accepted as DPoP")
	}
	if res := call(h, h.botKey, "list_credentials", map[string]any{"target": "web-01"}); res["status"] != "denied" {
		t.Fatalf("a bearer where a rule wants a proof: %v", res)
	}
	if res := call(h, h.botKey, "list_targets", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("a bearer call: %v", res)
	} else if rows := chainOf(t, h, res["call_id"].(string)); strings.Contains(rows[0].Detail, "proof:") {
		t.Fatalf("a bearer's row says it was proven: %s", rows[0].Detail)
	}

	// Binding an agent that exists, and unbinding it.
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	var botID int
	for _, a := range agents {
		if a["name"] == "bot" {
			botID = int(a["id"].(float64))
		}
	}
	path := fmt.Sprintf("/api/agents/%d/dpop", botID)
	h.want(h.do("POST", path, adminKey, map[string]any{"required": true}, nil), 400)
	h.want(h.do("POST", "/api/agents/999999/dpop", adminKey, map[string]any{"required": false}, nil), 404)
	var bound map[string]any
	h.want(h.do("POST", path, adminKey, map[string]any{"required": true, "jkt": other.Thumbprint()}, &bound), 200)
	if bound["dpop_jkt"] != other.Thumbprint() {
		t.Fatalf("bot, bound: %v", bound)
	}
	if status, _, _, _ := h.send(sent{scheme: "Bearer", credential: h.botKey}); status != 401 {
		t.Fatal("bot's key is still a bearer after it was bound")
	}
	if status, _, _, body := h.send(sent{scheme: "DPoP", credential: h.botKey, proofs: []string{other.Proof("POST", h.door(), h.botKey, dpoptest.Options{})}}); status != 200 {
		t.Fatalf("bot with its proof: %d %s", status, body)
	}
	var unbound map[string]any
	h.want(h.do("POST", path, adminKey, map[string]any{"required": false}, &unbound), 200)
	if status, _, _, _ := h.send(sent{scheme: "Bearer", credential: h.botKey}); status != 200 || unbound["dpop_required"] != nil || unbound["dpop_jkt"] != nil {
		t.Fatalf("bot, unbound: %v", unbound)
	}
	if countTrail(t, h.st, "admin", store.ActionAgentUpdated, fmt.Sprintf("agent:bot id:%d dpop:required jkt:%s", botID, other.Thumbprint())) != 1 ||
		countTrail(t, h.st, "admin", store.ActionAgentUpdated, fmt.Sprintf("agent:bot id:%d dpop:off", botID)) != 1 {
		t.Fatal("binding and unbinding are not on the trail")
	}
}

// modernProven sends one request of the stateless revision with a credential
// presented as the test says.
func modernProven(h *mcpHarness, scheme, credential string, proofs []string) (int, string) {
	h.t.Helper()
	header := map[string]string{"Authorization": scheme + " " + credential}
	if len(proofs) > 0 {
		header["DPoP"] = proofs[0]
	}
	status, out := modern(h, modernMsg{key: credential, method: "tools/call", params: map[string]any{"name": "list_targets", "arguments": map[string]any{}}, header: header})
	return status, fmt.Sprint(out)
}

// TestTokenBoundToAKey: a workload token its issuer bound to a key (cnf.jkt)
// is accepted only with a proof of that key, whatever the agent was
// registered as; an agent registered to prove possession is refused a token
// that names no key; a token bound by something PAMvMCP cannot check is not
// taken for a bearer; and an agent bound to an issuer registers no key of
// its own.
func TestTokenBoundToAKey(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp", Scopes: jwtid.ScopesIgnore}})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	late := &lateStore{}
	h := newMCPHarnessWith(t, proofPolicy, func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
	})
	late.st = h.st
	key, other := dpoptest.New(t), dpoptest.New(t)
	bind := func(name, sub string, dp map[string]any) int {
		body := map[string]any{"name": name, "owner": "alice", "identity": map[string]any{"issuer": is.URL, "subject": sub}}
		if dp != nil {
			body["dpop"] = dp
		}
		return h.do("POST", "/api/agents", adminKey, body, nil).StatusCode
	}
	if code := bind("refused", "svc-x", map[string]any{"required": true, "jkt": key.Thumbprint()}); code != 400 {
		t.Fatalf("an agent bound to an issuer naming a key of its own: %d", code)
	}
	if bind("deployer", "svc-deployer", nil) != 201 || bind("strict", "svc-strict", map[string]any{"required": true}) != 201 {
		t.Fatal("binding the agents")
	}
	if countTrail(t, h.st, "admin", "agent.create", "dpop:required key:token") != 1 {
		t.Fatal("the strict agent's row does not say its proof key is its token's")
	}
	token := func(sub string, cnf any) string {
		c := jwtidtest.Claims{Sub: sub}
		if cnf != nil {
			c.Extra = map[string]any{"cnf": cnf}
		}
		return is.Token(t, "ES256", c)
	}
	jkt := map[string]any{"jkt": key.Thumbprint()}
	type try struct {
		scheme, token string
		by            *dpoptest.Key
		want          int
	}
	boundTok, bearerTok := token("svc-deployer", jkt), token("svc-deployer", nil)
	strictBound, strictBearer := token("svc-strict", jkt), token("svc-strict", nil)
	for why, c := range map[string]try{
		"a bearer token, an agent that is a bearer":     {"Bearer", bearerTok, nil, 200},
		"a bound token with its proof":                  {"DPoP", boundTok, key, 200},
		"a bound token as a bearer":                     {"Bearer", boundTok, nil, 401},
		"a bound token as a bearer, with its proof":     {"Bearer", boundTok, key, 401},
		"a bound token with no proof":                   {"DPoP", boundTok, nil, 401},
		"a bound token with another key's proof":        {"DPoP", boundTok, other, 401},
		"a bearer token presented as DPoP":              {"DPoP", bearerTok, key, 401},
		"the strict agent, a bound token and its proof": {"DPoP", strictBound, key, 200},
		"the strict agent, a token that names no key":   {"Bearer", strictBearer, nil, 401},
		"the strict agent, the same as DPoP":            {"DPoP", strictBearer, key, 401},
		"a token bound by a certificate":                {"Bearer", token("svc-deployer", map[string]any{"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"}), nil, 401},
		"a token whose jkt is no thumbprint":            {"DPoP", token("svc-deployer", map[string]any{"jkt": "short"}), key, 401},
		"a token whose cnf is no object":                {"Bearer", token("svc-deployer", "jkt"), nil, 401},
	} {
		m := sent{scheme: c.scheme, credential: c.token}
		if c.by != nil {
			m.proofs = []string{c.by.Proof("POST", h.door(), c.token, dpoptest.Options{})}
		}
		if status, _, _, body := h.send(m); status != c.want {
			t.Errorf("%s: %d %s, want %d", why, status, body, c.want)
		}
	}
	// A proof made for one token is none for the next one the issuer mints.
	next := token("svc-deployer", jkt)
	if status, _, _, _ := h.send(sent{scheme: "DPoP", credential: next, proofs: []string{key.Proof("POST", h.door(), boundTok, dpoptest.Options{})}}); status != 401 {
		t.Fatal("a proof made for another token was accepted")
	}
}

// TestProofTravelsWithTheCall: a call parked by a request that proved
// possession is judged as proven when a human decides it, though the request
// is gone; a delegated bearer for a child that must prove possession is the
// child's to prove; a what-if can be asked either way; and behind a named
// resource a proof is made for that name.
func TestProofTravelsWithTheCall(t *testing.T) {
	h := newMCPHarnessWith(t, proofPolicy, func(o *api.Options) { o.OAuthResource = "https://pam.example.test/mcp" })
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var sre struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "sam", "role": "approver", "groups": []string{"sre"}}, &sre), 201)
	key := dpoptest.New(t)
	var created struct {
		Key string `json:"key"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "prover", "owner": "alice", "dpop": map[string]any{"required": true, "jkt": key.Thumbprint()}}, &created), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", targetNamed(t, h, "db-01")), adminKey, map[string]any{"agent": "prover"}, nil), 201)
	const resource = "https://pam.example.test/mcp"
	with := func(credential string, m sent) sent {
		m.scheme, m.credential, m.proofs = "DPoP", credential, []string{key.Proof("POST", resource, credential, dpoptest.Options{})}
		return m
	}
	// The proof is made for the resource as the operator named it, not for
	// the address this replica happens to be reached at.
	if status, _, _, _ := h.send(sent{scheme: "DPoP", credential: created.Key, proofs: []string{key.Proof("POST", h.door(), created.Key, dpoptest.Options{})}}); status != 401 {
		t.Fatal("a proof for the replica's own address was accepted behind a named resource")
	}
	status, _, sid, body := h.send(with(created.Key, sent{}))
	if status != 200 {
		t.Fatalf("a proof for the named resource: %d %s", status, body)
	}
	status, out, _, body := h.send(with(created.Key, sent{session: sid, method: "tools/call", params: map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "db-01"}}}))
	if status != 200 {
		t.Fatalf("the call: %d %s", status, body)
	}
	parked := callResult(t, out)
	if parked["status"] != "pending_approval" || parked["rule_id"] != "db-needs-a-human" {
		t.Fatalf("a proven call the rule parks: %v", parked)
	}
	callID := parked["call_id"].(string)
	if p, err := h.st.GetParkedCall(t.Context(), callID); err != nil || !p.Proven {
		t.Fatalf("the parked call: %+v %v", p, err)
	}
	// The human decides; policy is asked again, of a caller that proved
	// possession when it asked, and the call runs.
	var decided map[string]any
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", sre.Token, map[string]any{"reason": "ok"}, &decided), 200)
	if decided["status"] != "executed" {
		t.Fatalf("decided: %v", decided)
	}
	for _, ev := range chainOf(t, h, callID) {
		if broker.ParseFields(ev.Detail)["proof"] != "dpop" {
			t.Fatalf("a row of the parked call does not say it was proven: %s (%s)", ev.Detail, ev.Action)
		}
	}
	// A what-if, either way.
	evaluate := func(proof string) map[string]any {
		t.Helper()
		body := map[string]any{"agent": "prover", "tool": "list_credentials", "args": map[string]any{"target": "db-01"}}
		if proof != "" {
			body["proof"] = proof
		}
		var v map[string]any
		h.want(h.do("POST", "/api/policy/evaluate", adminKey, body, &v), 200)
		return v
	}
	if v := evaluate("dpop"); v["effect"] != "require_approval" || v["rule_id"] != "db-needs-a-human" {
		t.Fatalf("what if, proven: %v", v)
	}
	if v := evaluate(""); v["effect"] != "deny" {
		t.Fatalf("what if, a bearer: %v", v)
	}
	// mtls is a proof since PAMv2's Phase 19 (an X.509-SVID); a word that is
	// none is still refused.
	h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "prover", "tool": "list_targets", "proof": "mtls"}, nil), 200)
	h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": "prover", "tool": "list_targets", "proof": "x509"}, nil), 400)
	// The rehearsal judges a recorded call as proven when it was: a candidate
	// that drops the condition on the proof changes nothing about it.
	var sim struct{ Rows, Changed int }
	h.want(h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": strings.ReplaceAll(proofPolicy, "caller.proof: dpop, ", "")}, &sim), 200)
	if sim.Rows == 0 || sim.Changed != 0 {
		t.Fatalf("the rehearsal of a proven call: %+v", sim)
	}

	// A delegated bearer for the bound agent is the bound agent's to prove.
	botSID := h.initialize(h.botKey)
	del := callResult(t, mustRPC(h, h.botKey, botSID, "tools/call", map[string]any{"name": "delegate", "arguments": map[string]any{"agent": "prover", "minutes": 5, "tools": []string{"list_targets"}}}))
	if del["status"] != "executed" {
		t.Fatalf("delegate: %v", del)
	}
	handed := del["result"].(map[string]any)["token"].(string)
	if status, _, _, _ := h.send(sent{scheme: "Bearer", credential: handed}); status != 401 {
		t.Fatal("a delegated bearer for a bound agent was accepted as a bearer")
	}
	if status, _, _, _ := h.send(sent{scheme: "DPoP", credential: handed, proofs: []string{dpoptest.New(t).Proof("POST", resource, handed, dpoptest.Options{})}}); status != 401 {
		t.Fatal("a delegated bearer was accepted with a stranger's proof")
	}
	if status, _, _, body := h.send(with(handed, sent{})); status != 200 {
		t.Fatalf("a delegated bearer with the child's proof: %d %s", status, body)
	}
}

// TestAProofIsHeldToTheServersOwnAddress (gap G78): the address a proof must
// have been made for is one PAMvMCP knows, never one the sender names. A
// proof made for another server, relayed with that server's name in the
// Host header, is refused; with PAM_MCP_URL set that address is the one,
// whatever the request says of itself; and with nothing set a proof is
// taken only on this machine's own address.
func TestAProofIsHeldToTheServersOwnAddress(t *testing.T) {
	bound := func(h *mcpHarness, key *dpoptest.Key) string {
		t.Helper()
		var out map[string]any
		h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "prover", "owner": "alice", "dpop": map[string]any{"required": true, "jwk": key.JWK()}}, &out), 201)
		return out["key"].(string)
	}
	// Nothing configured: the door is where the test reaches it, a loopback
	// address, and a proof for it is good.
	h := newMCPHarnessWith(t, proofPolicy, nil)
	key := dpoptest.New(t)
	secret := bound(h, key)
	if status, _, _, body := h.send(sent{scheme: "DPoP", credential: secret, proofs: []string{key.Proof("POST", h.door(), secret, dpoptest.Options{})}}); status != 200 {
		t.Fatalf("a proof for the door on this machine: %d %s", status, body)
	}
	// The same agent, phished: it made a proof for a relay's address. The
	// relay presents it here and says, in the Host header, that here is
	// there.
	const relay = "relay.evil.example"
	for _, door := range []string{"http://" + relay + "/mcp", "https://" + relay + "/mcp"} {
		if status, _, _, _ := h.send(sent{scheme: "DPoP", credential: secret, host: relay, proofs: []string{key.Proof("POST", door, secret, dpoptest.Options{})}}); status != 401 {
			t.Fatalf("a proof made for %s, relayed with its name as the Host: %d", door, status)
		}
	}
	if n := countTrail(t, h.st, "prover", store.ActionProofRefused, "PAM_MCP_URL"); n != 1 {
		t.Fatalf("%d rows say there is no address to hold the proof to", n)
	}

	// The address set: proofs are held to it, and to nothing the request
	// says of itself.
	const door = "https://pam.example.test/mcp"
	h = newMCPHarnessWith(t, proofPolicy, func(o *api.Options) { o.MCPURL = door })
	secret = bound(h, key)
	if status, _, _, body := h.send(sent{scheme: "DPoP", credential: secret, host: relay, proofs: []string{key.Proof("POST", door, secret, dpoptest.Options{})}}); status != 200 {
		t.Fatalf("a proof for the address set: %d %s", status, body)
	}
	for name, m := range map[string]sent{
		"a proof for where the request arrived": {proofs: []string{key.Proof("POST", h.door(), secret, dpoptest.Options{})}},
		"a proof for the relay, as the relay":   {host: relay, proofs: []string{key.Proof("POST", "https://"+relay+"/mcp", secret, dpoptest.Options{})}},
	} {
		m.scheme, m.credential = "DPoP", secret
		if status, _, _, _ := h.send(m); status != 401 {
			t.Fatalf("%s: %d", name, status)
		}
	}
}
