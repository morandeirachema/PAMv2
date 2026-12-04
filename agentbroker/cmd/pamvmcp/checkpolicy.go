package main

import (
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
)

// checkPolicy validates a policy file with the loader the server uses
// (Phase 20): the same strictness, the same error text, no other configuration
// needed, so a CI job can refuse a bad file before it reaches a ConfigMap.
// It returns the number of rules the file holds.
func checkPolicy(path string) (int, error) {
	eng, err := policy.LoadFile(path)
	if err != nil {
		return 0, err
	}
	return len(eng.Rules()), nil
}
