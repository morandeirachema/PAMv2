package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/policy"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/vault"
)

const inventoryPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: creds
    tool: list_credentials
    agents: [bot]
    effect: allow
`

// mcpHarness is the REST harness plus a live MCP front door over the same store.
type mcpHarness struct {
	*harness
	server *api.Server
	broker *broker.Broker
	vault  *vault.Vault
	// masterKey is the vault's PAM_MASTER_KEY, for a test that seals a token
	// as the agent broker did before PAMv2's Phase 2.
	masterKey string
	verifier  agentid.Verifier
	resolver  *auth.Resolver
	botKey    string
	rogueKey  string
}

func newMCPHarness(t *testing.T, policyYAML string) *mcpHarness {
	return newMCPHarnessWith(t, policyYAML, nil)
}

// newMCPHarnessWith lets a test adjust the api options (guard, ssh connector).
func newMCPHarnessWith(t *testing.T, policyYAML string, tweak func(*api.Options)) *mcpHarness {
	t.Helper()
	return newMCPHarnessStore(t, policyYAML, tweak, nil)
}

// newMCPHarnessStore lets a test give the API another store over the
// harness's own (wrap): pam-server's, whose inventory is the server's.
func newMCPHarnessStore(t *testing.T, policyYAML string, tweak func(*api.Options), wrap func(*memstore.Memstore) store.Store) *mcpHarness {
	t.Helper()
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	v, _ = v.ReadsV1(mk) // as pam-broker builds it: v1: tokens under PAM_MASTER_KEY open
	st := memstore.New()
	b := newBrokerOver(t, st, policyYAML)
	verifier := newVerifier(st)
	resolver := api.NewResolver(adminKey, st)
	opts := api.Options{Version: "test", Agents: verifier, Broker: b, SessionKey: []byte("0123456789abcdef0123456789abcdef")}
	if tweak != nil {
		tweak(&opts)
	}
	var apiStore store.Store = st
	if wrap != nil {
		apiStore = wrap(st)
	}
	s, err := api.New(apiStore, v, resolver, opts)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	h := &mcpHarness{harness: &harness{t: t, srv: srv, st: st}, server: s, broker: b, vault: v, masterKey: mk, verifier: verifier, resolver: resolver}

	// Inventory: alice owns two agents; bot is granted web-01 only.
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "alice", "role": "approver"}, nil), 201)
	var ag struct {
		Key string `json:"key"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "bot", "owner": "alice"}, &ag), 201)
	h.botKey = ag.Key
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "rogue", "owner": "alice"}, &ag), 201)
	h.rogueKey = ag.Key
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "web-01", "host": "10.0.0.5"}, &tgt), 201)
	webID := int(tgt["id"].(float64))
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "db-01", "host": "10.0.0.9"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", webID), adminKey, map[string]any{"username": "root", "secret": "hunter2"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", webID), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	return h
}

func newVerifier(st *memstore.Memstore) agentid.Verifier { return agentid.NewStaticVerifier(st) }

// newBrokerOver builds a broker (its own registry and chain writer) over st,
// the way each replica does; the chain key is fresh per broker, which the
// memstore chain tolerates because nothing in these tests verifies it across
// brokers.
func newBrokerOver(t *testing.T, st *memstore.Memstore, policyYAML string) *broker.Broker {
	t.Helper()
	eng, err := policy.Load(strings.NewReader(policyYAML))
	if err != nil {
		t.Fatal(err)
	}
	kt, _ := auditchain.GenerateKeyText()
	key, _ := auditchain.ParseKeyText(kt)
	seed, _ := auditchain.GenerateSignSeedText()
	sk, _ := auditchain.ParseSignSeedText(seed)
	chain, _ := auditchain.New(key, sk, st)
	return broker.New(eng, broker.NewRegistry(), chain).WithArgCap(16384).WithResultCap(65536)
}

// rpc posts one JSON-RPC request as the given agent and returns the HTTP
// response plus the decoded JSON-RPC response (nil for a non-200).
func (h *mcpHarness) rpc(key, session, version string, method string, params any) (*http.Response, map[string]any) {
	h.t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, _ := http.NewRequest("POST", h.srv.URL+"/mcp", bytes.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	if version != "" {
		req.Header.Set("MCP-Protocol-Version", version)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	if resp.StatusCode != 200 {
		return resp, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		h.t.Fatalf("bad JSON-RPC body: %s", raw)
	}
	return resp, out
}

func (h *mcpHarness) initialize(key string) string {
	h.t.Helper()
	resp, out := h.rpc(key, "", "", "initialize", map[string]any{"protocolVersion": "2025-03-26", "clientInfo": map[string]any{"name": "test-client", "version": "1"}})
	h.want(resp, 200)
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" || out["result"].(map[string]any)["protocolVersion"] != "2025-03-26" {
		h.t.Fatalf("initialize: %v %v", resp.Header, out)
	}
	return sid
}

func TestMCPFrontDoor(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)

	// Authentication: opaque 401s.
	resp, _ := h.rpc("", "", "", "initialize", nil)
	h.want(resp, 401)
	resp, _ = h.rpc("not-a-key", "", "", "initialize", nil)
	h.want(resp, 401)

	sid := h.initialize(h.botKey)

	// Transport rules.
	resp, _ = h.rpc(h.botKey, "", "", "tools/list", nil)
	h.want(resp, 400) // session required after initialize
	resp, _ = h.rpc(h.botKey, sid, "", "initialize", map[string]any{"protocolVersion": "2025-06-18"})
	h.want(resp, 400) // a live session cannot re-initialize
	resp, _ = h.rpc(h.botKey, sid, "1999-01-01", "tools/list", nil)
	h.want(resp, 400) // unsupported revision
	resp, _ = h.rpc(h.rogueKey, sid, "", "tools/list", nil)
	h.want(resp, 404) // another agent cannot drive this session

	// tools/list is narrowed by policy: rogue is not in creds' agents.
	_, out := h.rpc(h.botKey, sid, "2025-03-26", "tools/list", nil)
	if names := ruledTools(t, out); strings.Join(names, ",") != "list_credentials,list_targets" { // ssh_exec hidden: no rule could allow it
		t.Fatalf("bot tools: %v", names)
	}
	rsid := h.initialize(h.rogueKey)
	_, out = h.rpc(h.rogueKey, rsid, "", "tools/list", nil)
	if names := ruledTools(t, out); strings.Join(names, ",") != "list_targets" {
		t.Fatalf("rogue tools: %v", names)
	}

	// list_targets answers for granted targets only.
	_, out = h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets"})
	res := callResult(t, out)
	if res["isError"] != false || res["status"] != "executed" {
		t.Fatalf("%v", res)
	}
	targets := res["result"].(map[string]any)["targets"].([]any)
	if len(targets) != 1 || targets[0].(map[string]any)["name"] != "web-01" {
		t.Fatalf("bot sees %v", targets)
	}
	_, out = h.rpc(h.rogueKey, rsid, "", "tools/call", map[string]any{"name": "list_targets"})
	if len(callResult(t, out)["result"].(map[string]any)["targets"].([]any)) != 0 {
		t.Fatal("rogue should see no targets")
	}

	// list_credentials: metadata only, ungranted target refused, denial for rogue.
	_, out = h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}})
	res = callResult(t, out)
	text := res["text"].(string)
	if res["status"] != "executed" || !strings.Contains(text, `"username":"root"`) || strings.Contains(text, "hunter2") || strings.Contains(text, "v1:") || strings.Contains(text, "v2:") {
		t.Fatalf("credential listing: %s", text)
	}
	_, out = h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "db-01"}})
	if res := callResult(t, out); res["status"] != "failed" || res["isError"] != true || !strings.Contains(res["reason"].(string), "not authorized") {
		t.Fatalf("%v", res)
	}
	_, out = h.rpc(h.rogueKey, rsid, "", "tools/call", map[string]any{"name": "list_credentials", "arguments": map[string]any{"target": "web-01"}})
	if res := callResult(t, out); res["status"] != "denied" || res["isError"] != true {
		t.Fatalf("%v", res)
	}
	// Schema: undeclared argument refused before policy.
	_, out = h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{"targt": "x"}})
	if res := callResult(t, out); res["status"] != "failed" {
		t.Fatalf("%v", res)
	}
	// Unknown tool: JSON-RPC succeeds, outcome is a denial.
	_, out = h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "rm_everything"})
	if res := callResult(t, out); res["status"] != "denied" {
		t.Fatalf("%v", res)
	}

	// Batch + notification.
	body := []byte(`[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":7,"method":"ping"}]`)
	req, _ := http.NewRequest("POST", h.srv.URL+"/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+h.botKey)
	req.Header.Set("Mcp-Session-Id", sid)
	bresp, _ := http.DefaultClient.Do(req)
	var batch []map[string]any
	_ = json.NewDecoder(bresp.Body).Decode(&batch)
	if bresp.StatusCode != 200 || len(batch) != 1 || batch[0]["id"].(float64) != 7 {
		t.Fatalf("batch: %d %v", bresp.StatusCode, batch)
	}

	// GET is 405; DELETE ends the session.
	req, _ = http.NewRequest("GET", h.srv.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+h.botKey)
	gresp, _ := http.DefaultClient.Do(req)
	if gresp.StatusCode != 405 {
		t.Fatalf("GET /mcp: %d", gresp.StatusCode)
	}
	req, _ = http.NewRequest("DELETE", h.srv.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+h.botKey)
	req.Header.Set("Mcp-Session-Id", sid)
	dresp, _ := http.DefaultClient.Do(req)
	if dresp.StatusCode != 204 {
		t.Fatalf("DELETE /mcp: %d", dresp.StatusCode)
	}
	// Session ids are self-authenticating (Phase 14): DELETE forgets the cached
	// client provenance, the id itself stays valid until its expiry, and no
	// replica needs to be told. A forged or foreign id is still refused.
	resp, _ = h.rpc(h.botKey, sid, "", "ping", nil)
	h.want(resp, 200)
	// A forgery changes a character that carries data (the middle one), and
	// another spelling of the same bytes (the last character's unused bits)
	// is no id either.
	mid := len(sid) / 2
	other := byte('A')
	if sid[mid] == 'A' {
		other = 'B'
	}
	resp, _ = h.rpc(h.botKey, sid[:mid]+string(other)+sid[mid+1:], "", "ping", nil)
	h.want(resp, 404)
	if spelled := respell(sid); spelled != sid {
		resp, _ = h.rpc(h.botKey, spelled, "", "ping", nil)
		h.want(resp, 404)
	}

	// A disabled agent is 401 at once.
	k, _ := h.st.GetAgentKeyByName(t.Context(), "bot")
	_ = h.st.SetAgentKeyDisabled(t.Context(), k.ID, true)
	resp, _ = h.rpc(h.botKey, "", "", "initialize", nil)
	h.want(resp, 401)

	// Primary trail: brokered calls recorded with the agent as actor, the owner,
	// the declared client, and the transport; the chain verifies.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	var executed, denied int
	for _, e := range evs {
		d := e["detail"].(string)
		switch e["action"] {
		case "broker.tool_call.executed":
			executed++
			if e["actor"] != "bot" && e["actor"] != "rogue" || !strings.Contains(d, "via:mcp") || !strings.Contains(d, `owner:"alice"`) || !strings.Contains(d, `client:"test-client/1"`) {
				t.Fatalf("executed row: %v", e)
			}
		case "broker.tool_call.denied":
			denied++
		}
		if strings.Contains(d, "hunter2") {
			t.Fatal("secret in audit")
		}
	}
	if executed < 3 || denied < 2 {
		t.Fatalf("trail: executed=%d denied=%d", executed, denied)
	}
	chainEvents, _ := h.st.ListChain(t.Context(), 0)
	if len(chainEvents) == 0 {
		t.Fatal("no chain events")
	}
}

func toolNames(out map[string]any) []string {
	var names []string
	for _, tl := range out["result"].(map[string]any)["tools"].([]any) {
		names = append(names, tl.(map[string]any)["name"].(string))
	}
	return names
}

// ruledTools is a tools/list as policy narrows it: the names without the two
// tools over a parked call, which every agent is listed whatever the rules
// say (Phase 45) and which must therefore be there.
func ruledTools(t *testing.T, out map[string]any) []string {
	t.Helper()
	names, parked := []string{}, 0
	for _, n := range toolNames(out) {
		if policy.ReservedTool(n) {
			parked++
			continue
		}
		names = append(names, n)
	}
	if parked != 2 {
		t.Fatalf("tools/list does not offer collect_result and withdraw_call: %v", toolNames(out))
	}
	return names
}

// callResult flattens a tools/call response: structuredContent fields plus
// isError and the text block.
func callResult(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	if out["error"] != nil {
		t.Fatalf("rpc error: %v", out["error"])
	}
	r := out["result"].(map[string]any)
	sc := r["structuredContent"].(map[string]any)
	sc["isError"] = r["isError"]
	sc["text"] = r["content"].([]any)[0].(map[string]any)["text"]
	return sc
}

// mustChain returns the broker chain rows.
func mustChain(t *testing.T, h *mcpHarness) []store.ChainEvent {
	t.Helper()
	evs, err := h.st.ListChain(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// An initialize inside a JSON-RPC batch must not re-initialize the live
// session the batch runs under, exactly as the single form is refused (gap G33).
func TestBatchInitializeOnLiveSessionRefused(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	resp, _ := h.rpc(h.botKey, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "first", "version": "1"}})
	sid := resp.Header.Get("Mcp-Session-Id")
	batch := `[{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"second","version":"2"}}}]`
	req, _ := http.NewRequest("POST", h.srv.URL+"/mcp", bytes.NewReader([]byte(batch)))
	req.Header.Set("Authorization", "Bearer "+h.botKey)
	req.Header.Set("Mcp-Session-Id", sid)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatalf("batched initialize on a live session: %d", res.StatusCode)
	}
	_, out := h.rpc(h.botKey, sid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}})
	if out == nil {
		t.Fatal("tools/call failed")
	}
	evs, _ := h.st.ListChain(t.Context(), 0)
	if last := evs[len(evs)-1]; last.Client != "first/1" {
		t.Fatalf("provenance overwritten: %q", last.Client)
	}
}

// respell is id with its last character's unused low bits set, where it has
// any: the same bytes under another spelling, which a strict decoder refuses.
func respell(id string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	unused := map[int]int{2: 4, 3: 2}[len(id)%4] // trailing chars of a partial group -> unused bits
	if unused == 0 {
		return id
	}
	v := strings.IndexByte(alphabet, id[len(id)-1])
	return id[:len(id)-1] + string(alphabet[v|(1<<unused-1)])
}
