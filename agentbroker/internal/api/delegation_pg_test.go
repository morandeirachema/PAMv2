package api_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

// TestDelegationAcrossReplicasPostgres runs the delegation story on the engine
// production uses, over two replicas sharing one database: minted on A, the
// bearer works on B; the call it parks on B carries its chain and owners
// through the parked_calls row, so A refuses both owners; a revocation on A is
// a 401 on B at once and withdraws the parked call.
func TestDelegationAcrossReplicasPostgres(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	kt, _ := auditchain.GenerateKeyText()
	key, _ := auditchain.ParseKeyText(kt)
	seed, _ := auditchain.GenerateSignSeedText()
	sk, _ := auditchain.ParseSignSeedText(seed)
	srv := sshtest.Start(t, "root", "vaulted-pw")
	replica := func() *mcpHarness {
		eng, err := policy.Load(strings.NewReader(delegationPolicy))
		if err != nil {
			t.Fatal(err)
		}
		chain, _ := auditchain.New(key, sk, st)
		b := broker.New(eng, broker.NewRegistry(), chain).WithApproval(st, v, time.Hour)
		s, err := api.New(st, v, auth.NewResolver(adminKey, st), api.Options{Version: "pg", Agents: agentid.NewStaticVerifier(st), Broker: b,
			SSH: sshexec.Config{Timeout: 5 * time.Second}, SessionKey: []byte("0123456789abcdef0123456789abcdef")})
		if err != nil {
			t.Fatal(err)
		}
		hs := httptest.NewServer(s.Handler())
		t.Cleanup(hs.Close)
		return &mcpHarness{harness: &harness{t: t, srv: hs}, server: s, broker: b, vault: v}
	}
	a, b := replica(), replica()

	tok := map[string]string{}
	for _, u := range []string{"olivia", "wendy", "sam"} {
		var out struct {
			Token string `json:"token"`
		}
		a.want(a.do("POST", "/api/users", adminKey, map[string]any{"username": u, "role": "approver", "groups": []string{"sre"}}, &out), 201)
		tok[u] = out.Token
	}
	keys := map[string]string{}
	for _, ag := range [][2]string{{"orch", "olivia"}, {"worker", "wendy"}} {
		var out struct {
			Key string `json:"key"`
		}
		a.want(a.do("POST", "/api/agents", adminKey, map[string]any{"name": ag[0], "owner": ag[1]}, &out), 201)
		keys[ag[0]] = out.Key
	}
	var tgt map[string]any
	a.want(a.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	tid := int(tgt["id"].(float64))
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/credentials", tid), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	for _, ag := range []string{"orch", "worker"} {
		a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid), adminKey, map[string]any{"agent": ag}, nil), 201)
	}

	// Minted on A.
	sid := a.initialize(keys["orch"])
	res := callResult(t, mustRPC(a, keys["orch"], sid, "tools/call", map[string]any{"name": "delegate", "arguments": map[string]any{"agent": "worker", "minutes": 10, "tools": []string{"list_targets", "ssh_exec"}}}))
	if res["status"] != "executed" {
		t.Fatalf("mint: %v", res)
	}
	token := res["result"].(map[string]any)["token"].(string)
	delegationID := int(res["result"].(map[string]any)["delegation"].(float64))

	// Used on B: the intersection of grants, and a call parked under the chain.
	csid := b.initialize(token)
	lt := callResult(t, mustRPC(b, token, csid, "tools/call", map[string]any{"name": "list_targets"}))
	if ts := lt["result"].(map[string]any)["targets"].([]any); lt["status"] != "executed" || len(ts) != 1 {
		t.Fatalf("child on B: %v", lt)
	}
	park := callResult(t, mustRPC(b, token, csid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "reboot"}}))
	if park["status"] != "pending_approval" {
		t.Fatalf("park on B: %v", park)
	}
	callID := park["call_id"].(string)
	var queue []map[string]any
	a.want(a.do("GET", "/api/approvals", tok["sam"], nil, &queue), 200)
	if len(queue) != 1 || queue[0]["actor_chain"] != "orch>worker" || queue[0]["owner"] != "olivia" {
		t.Fatalf("queue on A: %v", queue)
	}
	a.want(a.do("POST", "/api/approvals/"+callID+"/approve", tok["olivia"], nil, nil), 403)
	a.want(a.do("POST", "/api/approvals/"+callID+"/approve", tok["wendy"], nil, nil), 403)

	// Revoked on A: refused on B at once, the parked call withdrawn.
	var rev map[string]any
	a.want(a.do("POST", fmt.Sprintf("/api/delegations/%d/revoke", delegationID), tok["sam"], map[string]any{"reason": "done"}, &rev), 200)
	if rev["parked"].(float64) != 1 {
		t.Fatalf("revoke: %v", rev)
	}
	if resp, _ := b.rpc(token, csid, "", "tools/list", nil); resp.StatusCode != 401 {
		t.Fatalf("revoked bearer on B: %d", resp.StatusCode)
	}
	a.want(a.do("GET", "/api/approvals", adminKey, nil, &queue), 200)
	var rows []store.Delegation
	b.want(b.do("GET", "/api/delegations", adminKey, nil, &rows), 200)
	if len(queue) != 0 || len(rows) != 1 || rows[0].RevokedBy != "sam" || len(srv.Commands()) != 0 {
		t.Fatalf("queue %v rows %+v host ran %v", queue, rows, srv.Commands())
	}
	evs, err := st.ListChain(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	chained := 0
	for _, ev := range evs {
		if ev.Actor == "worker" && strings.Contains(ev.Detail, "actor_chain:orch>worker") {
			chained++
		}
	}
	if chained < 5 { // requested + executed, pending, two refusals, withdrawn
		t.Fatalf("%d chain rows carry the chain", chained)
	}
}
