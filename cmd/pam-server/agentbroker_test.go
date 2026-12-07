package main

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/program"
	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/config"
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
	t.Setenv("PAM_POLICY_FILE", "../../agentbroker/deploy/policy.example.yaml")
	t.Setenv("PAM_BROKER_POLICY_FILE", "/etc/pam/broker.yaml")
	if _, err := config.Load(); err == nil || !strings.Contains(err.Error(), "PAM_BROKER_POLICY_FILE: this server's own broker gave way") {
		t.Fatalf("the server's own broker's policy file: %v", err)
	}
	t.Setenv("PAM_BROKER_POLICY_FILE", "")

	// With it, on its own listener, until the context ends.
	agentCfg, err := agentBrokerConfig(&config.Config{})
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
	handler, err := api.New(srvStore, v, resolver, nil, api.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- program.Run(ctx, agentCfg, program.Options{Version: "test", ListenAddr: addr, Log: discardLogger(),
			ServerDoor: handler.AgentDoor(), Inventory: srvStore})
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := http.Get("http://" + addr + "/healthz")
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
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/api/targets", strings.NewReader(`{"name":"one-inv","host":"10.0.0.7"}`))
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
