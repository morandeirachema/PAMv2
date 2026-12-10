package auth

import (
	"crypto/rand"
	"encoding/hex"
)

// The prefixes of the bearers PAMv2 mints (PAMv2's Phase 11), so that a
// secret scanner can recognise one in a repository, a log or a paste:
// deploy/secret-scanning/gitleaks.toml holds a rule for each, and a test holds
// the rules to what is minted. A bearer is stored and looked up only by its
// SHA-256 (TokenHash), so a prefix decides nothing and a bearer minted before
// it existed still works.
const (
	// PersonTokenPrefix marks a person's token, and an application key.
	PersonTokenPrefix = "pamt_"
	// AgentKeyPrefix marks an AI agent's key (since PAMv2's Phase 11; keys
	// issued before are 43 characters of URL-safe base64 with no prefix).
	AgentKeyPrefix = "pama_"
	// DelegationTokenPrefix marks a delegated bearer (agentid).
	DelegationTokenPrefix = "pamd_"
)

// NewPersonToken returns a person's token: PersonTokenPrefix and 24 random
// bytes in lower-case hex.
func NewPersonToken() (string, error) { return mint(PersonTokenPrefix, 24) }

// NewAgentKey returns an agent's key: AgentKeyPrefix and 32 random bytes in
// lower-case hex.
func NewAgentKey() (string, error) { return mint(AgentKeyPrefix, 32) }

func mint(prefix string, n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}
