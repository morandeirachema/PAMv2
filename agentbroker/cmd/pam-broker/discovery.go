package main

import (
	"fmt"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/config"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s"
)

// k8sDiscovery builds the Kubernetes discovery connector (Phase 37) or says
// why it cannot: no service-account mount, an unreadable CA or token file, or
// an issuer PAMvMCP does not trust (a workload bound under it could never
// authenticate). Fail loud, at start.
func k8sDiscovery(cfg *config.Config, issuers *jwtid.Verifier) (*api.Discovery, error) {
	var kc k8s.Config
	var err error
	if cfg.K8sDiscovery == "in-cluster" {
		kc, err = k8s.InCluster()
	} else {
		kc, err = k8s.FromFiles(cfg.K8sDiscovery, cfg.K8sCAFile, cfg.K8sTokenFile)
	}
	if err != nil {
		return nil, fmt.Errorf("kubernetes discovery: %w", err)
	}
	client, err := k8s.New(kc)
	if err != nil {
		return nil, fmt.Errorf("kubernetes discovery: %w", err)
	}
	if issuers == nil || !issuers.Known(cfg.K8sIssuer) {
		return nil, fmt.Errorf("kubernetes discovery: PAM_K8S_ISSUER %q is not an issuer in PAM_AGENT_ISSUERS_FILE", cfg.K8sIssuer)
	}
	return &api.Discovery{Client: client, Issuer: cfg.K8sIssuer, Namespaces: cfg.K8sNamespaces}, nil
}
