package auditchain

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// The signer lineage: which key signs a chain's heads and evidence, oldest
// first, each later one handed over to by the one before it (PAMvMCP Phase 43,
// the agent broker's; both programs' since PAMv2's Phase 6, which keep it in
// one setting and its seeds in one key custody).
const (
	// SettingSignerLineage is the setting that holds the lineage, as JSON; its
	// last entry is the signer in force. It is unset until the first rotation.
	SettingSignerLineage = "signer_lineage"
	// RootSignSeed is the key-material name of the lineage's root: the signer a
	// chain is opened with. A later signer's seed is RootSignSeed + "." + kid.
	RootSignSeed = "audit_sign_seed"
)

// Signers keeps a chain signing with the signer its lineage names, on every
// replica: read returns the lineage's stored text ("" while it is unset), open
// returns the text of a sealed seed by its key-material name. The lineage is
// read at most once per ttl; a signer other than the root is opened only when
// the lineage moves to it, and checked against the public key the lineage
// recorded for it before the chain signs with it.
type Signers struct {
	chain *Chain
	read  func(ctx context.Context) (string, error)
	open  func(ctx context.Context, name string) (string, error)
	ttl   time.Duration

	mu      sync.Mutex
	at      time.Time
	name    string
	lineage []LineageEntry
}

// NewSigners keeps c signing as its lineage says. c signs with the root, the
// key it was opened with, until the first Sync.
func NewSigners(c *Chain, read func(context.Context) (string, error), open func(context.Context, string) (string, error), ttl time.Duration) *Signers {
	return &Signers{chain: c, read: read, open: open, ttl: ttl}
}

// Chain is the chain these signers sign for.
func (s *Signers) Chain() *Chain { return s.chain }

// Lineage reads the stored lineage: its text ("" while unset, which a
// rotation compares and swaps from) and its parse. While unset the lineage is
// the root alone, the key the chain signs with.
func (s *Signers) Lineage(ctx context.Context) (string, []LineageEntry, error) {
	raw, err := s.read(ctx)
	if err != nil {
		return "", nil, err
	}
	if raw == "" {
		pub := s.chain.PublicKey()
		return "", []LineageEntry{{Name: RootSignSeed, KID: KeyID(pub), PublicKey: hex.EncodeToString(pub)}}, nil
	}
	var lineage []LineageEntry
	if err := json.Unmarshal([]byte(raw), &lineage); err != nil || len(lineage) == 0 {
		return "", nil, errors.New("signer lineage is unreadable")
	}
	return raw, lineage, nil
}

// Sync makes the chain sign with the signer the lineage names, and returns the
// lineage. Within ttl of the last read it answers what it read then.
func (s *Signers) Sync(ctx context.Context) ([]LineageEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lineage != nil && time.Since(s.at) < s.ttl {
		return s.lineage, nil
	}
	_, lineage, err := s.Lineage(ctx)
	if err != nil {
		return nil, err
	}
	cur := lineage[len(lineage)-1]
	if cur.Name != s.name {
		if cur.Name != RootSignSeed {
			seed, err := s.open(ctx, cur.Name)
			if err != nil {
				return nil, fmt.Errorf("signer %s: %w", cur.Name, err)
			}
			key, err := ParseSignSeedText(seed)
			if err != nil {
				return nil, err
			}
			if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != cur.PublicKey {
				return nil, errors.New("signer lineage disagrees with the sealed seed")
			}
			if err := s.chain.SetSignKey(key); err != nil {
				return nil, err
			}
		}
		s.name = cur.Name
	}
	s.at, s.lineage = time.Now(), lineage
	return lineage, nil
}

// Forget drops what Sync read, so that the next Sync reads the store: a
// rotation signs its hand-over with the key the lineage names now.
func (s *Signers) Forget() {
	s.mu.Lock()
	s.at = time.Time{}
	s.mu.Unlock()
}

// Signing records a rotation this replica made: the chain signs with the seed
// named name now, under lineage.
func (s *Signers) Signing(name string, lineage []LineageEntry) {
	s.mu.Lock()
	s.name, s.lineage, s.at = name, lineage, time.Now()
	s.mu.Unlock()
}
