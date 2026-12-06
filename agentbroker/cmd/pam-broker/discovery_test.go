package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/config"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s/k8stest"
)

// Phase 37: discovery starts only against a reachable configuration and an
// issuer PAMvMCP trusts; anything else stops the process at start.
func TestK8sDiscoveryStartup(t *testing.T) {
	is := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: is.URL, JWKSURL: is.JWKSURL(), Audience: "pamvmcp"}})
	if err != nil {
		t.Fatal(err)
	}
	kube := k8stest.New(t, "tok")
	dir := t.TempDir()
	ca, tok := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token")
	_ = os.WriteFile(ca, kube.CA(), 0o600)
	_ = os.WriteFile(tok, []byte("tok"), 0o600)
	cfg := &config.Config{K8sDiscovery: kube.URL, K8sCAFile: ca, K8sTokenFile: tok, K8sIssuer: is.URL, K8sNamespaces: []string{"agents"}}

	d, err := k8sDiscovery(cfg, jv)
	if err != nil || d.Issuer != is.URL || len(d.Namespaces) != 1 {
		t.Fatalf("good configuration: %+v %v", d, err)
	}
	cfg.K8sIssuer = "https://stranger.example"
	if _, err := k8sDiscovery(cfg, jv); err == nil || !strings.Contains(err.Error(), "not an issuer") {
		t.Fatalf("unknown issuer: %v", err)
	}
	cfg.K8sIssuer = is.URL
	cfg.K8sTokenFile = filepath.Join(dir, "missing")
	if _, err := k8sDiscovery(cfg, jv); err == nil {
		t.Fatal("a missing token file started")
	}
	cfg.K8sDiscovery = "in-cluster"
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := k8sDiscovery(cfg, jv); err == nil || !strings.Contains(err.Error(), "KUBERNETES_SERVICE_HOST") {
		t.Fatalf("in-cluster outside a pod: %v", err)
	}
}
