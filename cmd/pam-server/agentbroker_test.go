package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/program"
	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/config"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// TestTheServerRunsTheAgentBroker (PAMv2's Phase 5): pam-server runs the
// agent broker in its own process when the agent broker's policy file is set,
// on a listener of its own, from the same environment, with the server's door
// and its store, so that a target the agent broker's API makes is the
// server's (one inventory); not at all without it; and the server's own
// broker, which gave way to it, refuses to start.
func TestTheServerRunsTheAgentBroker(t *testing.T) {
	t.Setenv("PAM_MASTER_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	t.Setenv("PAM_API_KEY", "bootstrap-key-0123456789")
	t.Setenv("PAM_DATABASE_URL", "memory")

	// Off without its policy file.
	t.Setenv("PAM_POLICY_FILE", "")
	if c, err := agentBrokerConfig(&config.Config{}); c != nil || err != nil {
		t.Fatalf("the agent broker ran with no policy file: %v %v", c, err)
	}

	// The server's own broker gave way: its policy file refuses the start.
	t.Setenv("PAM_POLICY_FILE", "../../deploy/agent-broker/policy.example.yaml")
	t.Setenv("PAM_BROKER_POLICY_FILE", "/etc/pam/broker.yaml")
	if _, err := config.Load(); err == nil || !strings.Contains(err.Error(), "PAM_BROKER_POLICY_FILE: this server's own broker gave way") {
		t.Fatalf("the server's own broker's policy file: %v", err)
	}
	t.Setenv("PAM_BROKER_POLICY_FILE", "")

	// With it, on its own listener, until the context ends.
	// From the server's configuration, as run builds it: the settings both
	// programs read are the server's (PAMv2's Phase 7).
	serverCfg, err := config.Load()
	if err != nil {
		t.Fatalf("the server's configuration: %v", err)
	}
	agentCfg, err := agentBrokerConfig(serverCfg)
	if err != nil || agentCfg == nil {
		t.Fatalf("the agent broker's configuration: %v", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	// The server's side, as run wires it: its store, and its door over it.
	srvStore := memstore.New()
	mk, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(mk)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := auth.NewResolver(srvStore, "bootstrap-key-0123456789", "")
	if err != nil {
		t.Fatal(err)
	}
	// The one trail, opened as run opens it, and one signer lineage for both.
	trailKey, signKey := make([]byte, auditchain.KeySize), ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	oneTrail, err := auditchain.New(trailKey, signKey, srvStore)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTrail(context.Background(), srvStore, oneTrail); err != nil {
		t.Fatal(err)
	}
	signers := api.TrailSigners(oneTrail, srvStore, v)
	// The one SIEM stream, from the server's settings (PAMv2's Phase 6), which
	// the agent broker answers for and does not run twice.
	stream, err := oneStream(context.Background(), &config.Config{AuditForwardAddr: "127.0.0.1:9", AuditForwardProto: "udp", AuditForwardIntervalSec: 10},
		nil, srvStore, alert.Noop{}, discardLogger())
	if err != nil || stream == nil {
		t.Fatalf("the one stream: %v", err)
	}
	// One console (PAMv2's Phase 7): the agent broker's screens and API are
	// mounted on the server's listener, under /agents/, as run mounts them.
	agents := &agentsMount{}
	handler, err := api.New(srvStore, v, resolver, nil, api.Options{AuditTrail: oneTrail, AuditSigners: signers, AgentBroker: agents})
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(handler)
	t.Cleanup(web.Close)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- program.Run(ctx, agentCfg, program.Options{Version: "test", ListenAddr: addr, Log: discardLogger(),
			ServerDoor: handler.AgentDoor(), Inventory: srvStore, Trail: signers, SIEM: stream, Mount: agents.set})
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get(web.URL + "/agents/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("the agent broker never answered on %s: %v", addr, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// One inventory: the agent broker's API makes a target in the server's store.
	req, err := http.NewRequest(http.MethodPost, web.URL+"/agents/api/targets", strings.NewReader(`{"name":"one-inv","host":"10.0.0.7"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-Key", "bootstrap-key-0123456789")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("a target through the agent broker's API: %d", resp.StatusCode)
	}
	if tg, err := srvStore.GetTargetByName(context.Background(), "one-inv"); err != nil || tg.Protocol != "ssh" {
		t.Fatalf("the target is not the server's: %+v %v", tg, err)
	}
	// One trail (PAMv2's Phase 6, step 3b): the agent broker joined it once,
	// and what it records since is the trail's, chained.
	joins, err := srvStore.FindChain(context.Background(), store.ChainQuery{Action: store.TrailJoinedAction})
	if err != nil || len(joins) != 1 {
		t.Fatalf("the agent broker's trail did not join the one trail: %d rows %v", len(joins), err)
	}
	after, err := srvStore.ListChainAfter(context.Background(), joins[0].ID, 0)
	if err != nil || len(after) == 0 {
		t.Fatalf("the agent broker's record of the target is not in the one trail: %v", err)
	}
	if res, err := oneTrail.Verify(context.Background(), 0); err != nil || !res.OK || res.Count < 3 {
		t.Fatalf("the one trail does not verify: %+v %v", res, err)
	}
	vreq, _ := http.NewRequest(http.MethodGet, web.URL+"/agents/api/audit/verify", nil)
	vreq.Header.Set("X-API-Key", "bootstrap-key-0123456789")
	vresp, err := http.DefaultClient.Do(vreq)
	if err != nil {
		t.Fatal(err)
	}
	var verified struct {
		OK     bool            `json:"ok"`
		Before json.RawMessage `json:"before"`
	}
	err = json.NewDecoder(vresp.Body).Decode(&verified)
	_ = vresp.Body.Close()
	if err != nil || vresp.StatusCode != http.StatusOK || !verified.OK || len(verified.Before) == 0 {
		t.Fatalf("the agent broker's verify over the one trail: %d %+v %v", vresp.StatusCode, verified, err)
	}
	sreq, _ := http.NewRequest(http.MethodGet, web.URL+"/agents/api/siem/status", nil)
	sreq.Header.Set("X-API-Key", "bootstrap-key-0123456789")
	sresp, err := http.DefaultClient.Do(sreq)
	if err != nil {
		t.Fatal(err)
	}
	var status struct {
		Enabled bool   `json:"enabled"`
		Sink    string `json:"sink"`
		Target  string `json:"target"`
	}
	err = json.NewDecoder(sresp.Body).Decode(&status)
	_ = sresp.Body.Close()
	if err != nil || !status.Enabled || status.Sink != "syslog" || status.Target != "udp://127.0.0.1:9" {
		t.Fatalf("the agent broker's SIEM status is not the one stream's: %+v %v", status, err)
	}
	// Its own listener is the agents' door alone: no console, no
	// administration, and /mcp refuses a caller without a credential.
	if resp, err := http.Get("http://" + addr + "/api/targets"); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("the administration on the agent broker's own listener: %v %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	if resp, err := http.Post("http://"+addr+"/mcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the agents' door on the agent broker's own listener: %v %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the agent broker did not stop cleanly: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the agent broker did not stop when its context ended")
	}
}
