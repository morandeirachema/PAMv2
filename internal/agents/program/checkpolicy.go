package program

import (
	"github.com/morandeirachema/pamv2/internal/agents/policy"
)

// CheckPolicy validates a policy file with the loader the agent broker uses
// (PAMvMCP Phase 20): the same strictness, the same error text, no other
// configuration needed, so a CI job can refuse a bad file before it reaches a
// ConfigMap. It returns the number of rules the file holds. Both binaries'
// -checkpolicy run it (PAMv2's Phase 7).
func CheckPolicy(path string) (int, error) {
	eng, err := policy.LoadFile(path)
	if err != nil {
		return 0, err
	}
	return len(eng.Rules()), nil
}
