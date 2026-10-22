package api

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/auditchain"
	"github.com/morandeirachema/pamvmcp/internal/auth"
	"github.com/morandeirachema/pamvmcp/internal/store"
)

// Phase 29 — chain-signer rotation. The head signer is the one key an archived
// signed head is checked against, so it must be replaceable without forking
// history. A rotation seals a fresh seed into key material, appends a chain row
// that names the new public key and carries the old signer's endorsement of
// it, and records the lineage in a setting every replica reads before it signs
// a head. The chain HMAC key is untouched: verification of the rows themselves
// does not change, only which public key a head from that row on checks against.

const (
	// settingSignerLineage holds the JSON lineage, oldest first; the last entry
	// is the signer in force.
	settingSignerLineage = "signer_lineage"
	// custodySignSeed is the key-material name main.go loads the first signer
	// from (cmd/pamvmcp/custody.go); it is the lineage's root.
	custodySignSeed = "audit_sign_seed"
	// signerCacheTTL bounds how stale a replica's view of the lineage can be.
	signerCacheTTL = time.Second
)

// ActionSignerRotated is the primary-trail twin of store.ActionSignerRotated.
const ActionSignerRotated = store.ActionSignerRotated

// signerEntry is one link of the lineage: which sealed seed signs heads from
// which chain row on, endorsed by the previous signer.
type signerEntry struct {
	Name      string `json:"name"`
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"`
	FromID    int64  `json:"from_id"`
	At        string `json:"at,omitempty"`
	By        string `json:"by,omitempty"`
	// Handover is the previous signer's base64 ed25519 signature over this
	// public key (auditchain.VerifyHandover); empty for the root.
	Handover string `json:"handover_sig,omitempty"`
}

// signerCache is what this replica knows about the lineage and which seed its
// chain signs with.
type signerCache struct {
	mu      sync.Mutex
	at      time.Time
	name    string
	lineage []signerEntry
}

func (s *Server) signerRoutes() {
	// Only administrators hold manage_users; rotating the signer is theirs.
	s.mux.Handle("POST /api/audit/signer/rotate", s.authz(auth.CapManageUsers, s.rotateSigner))
}

// readLineage returns the stored lineage, or the root alone (the custody
// signer this replica loaded, from row 0) when nothing was ever rotated.
func (s *Server) readLineage(ctx context.Context) ([]signerEntry, error) {
	_, lineage, err := s.readLineageRaw(ctx)
	return lineage, err
}

// readLineageRaw returns the stored lineage text ("" while unset, when the
// lineage is the custody root alone) beside its parse, so a rotation can swap
// from exactly what it read (gap G43).
func (s *Server) readLineageRaw(ctx context.Context) (string, []signerEntry, error) {
	raw, err := s.store.GetSetting(ctx, settingSignerLineage)
	if errors.Is(err, store.ErrNotFound) {
		pub := s.opts.Broker.Chain().PublicKey()
		return "", []signerEntry{{Name: custodySignSeed, KID: auditchain.KeyID(pub), PublicKey: hex.EncodeToString(pub)}}, nil
	}
	if err != nil {
		return "", nil, err
	}
	var lineage []signerEntry
	if err := json.Unmarshal([]byte(raw), &lineage); err != nil || len(lineage) == 0 {
		return "", nil, errors.New("signer lineage is unreadable")
	}
	return raw, lineage, nil
}

// syncSigner makes this replica sign with the signer the lineage names, reading
// the store at most once per signerCacheTTL, and returns the lineage. The root
// is what main loaded from custody and needs no fetch; any later entry is a
// sealed seed in key material, opened with the vault and checked against the
// public key the lineage recorded for it.
func (s *Server) syncSigner(ctx context.Context) ([]signerEntry, error) {
	s.signer.mu.Lock()
	defer s.signer.mu.Unlock()
	if s.signer.lineage != nil && time.Since(s.signer.at) < signerCacheTTL {
		return s.signer.lineage, nil
	}
	lineage, err := s.readLineage(ctx)
	if err != nil {
		return nil, err
	}
	cur := lineage[len(lineage)-1]
	if cur.Name != s.signer.name {
		if cur.Name != custodySignSeed {
			sealed, err := s.store.GetKeyMaterial(ctx, cur.Name)
			if err != nil {
				return nil, fmt.Errorf("signer %s: %w", cur.Name, err)
			}
			seed, err := s.vault.Decrypt(ctx, sealed, store.KeyMaterialAAD(cur.Name))
			if err != nil {
				return nil, fmt.Errorf("signer %s: %w", cur.Name, err)
			}
			key, err := auditchain.ParseSignSeedText(seed)
			if err != nil {
				return nil, err
			}
			if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != cur.PublicKey {
				return nil, errors.New("signer lineage disagrees with the sealed seed")
			}
			if err := s.opts.Broker.Chain().SetSignKey(key); err != nil {
				return nil, err
			}
		}
		s.signer.name = cur.Name
	}
	s.signer.at, s.signer.lineage = time.Now(), lineage
	return lineage, nil
}

// rotateSigner is POST /api/audit/signer/rotate: a new seed sealed into key
// material, a chain row handing over (signed by the old key, naming the new),
// the lineage extended, this replica switched; the others follow within a
// second. A second administrator rotating at the same moment loses on the
// key-material insert and is told to retry.
func (s *Server) rotateSigner(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principalFrom(ctx)
	// Sign the hand-over with the key the lineage names now, not one a
	// one-second cache remembers, and build on exactly what was read (G43).
	s.signer.mu.Lock()
	s.signer.at = time.Time{}
	s.signer.mu.Unlock()
	if _, err := s.syncSigner(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "signer state unreadable")
		return
	}
	raw, lineage, err := s.readLineageRaw(ctx)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "signer state unreadable")
		return
	}
	chain := s.opts.Broker.Chain()
	if lineage[len(lineage)-1].PublicKey != hex.EncodeToString(chain.PublicKey()) {
		writeError(w, http.StatusConflict, "the signer changed while rotating; retry")
		return
	}
	seedText, err := auditchain.GenerateSignSeedText()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rng error")
		return
	}
	newKey, err := auditchain.ParseSignSeedText(seedText)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rng error")
		return
	}
	newPub := newKey.Public().(ed25519.PublicKey)
	kid := auditchain.KeyID(newPub)
	name := custodySignSeed + "." + kid
	sealed, err := s.vault.Encrypt(ctx, seedText, store.KeyMaterialAAD(name))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "vault error")
		return
	}
	if err := s.store.PutKeyMaterial(ctx, name, sealed); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "a rotation is in progress; retry")
			return
		}
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	oldPub := chain.PublicKey()
	handover := chain.SignHandover(newPub)
	row, err := chain.Append(ctx, store.ChainEvent{
		Actor:  p.Name,
		Action: store.ActionSignerRotated,
		Detail: fmt.Sprintf("kid:%s public_key:%s previous_kid:%s name:%s handover_sig:%s", kid, hex.EncodeToString(newPub), auditchain.KeyID(oldPub), name, handover),
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit log unavailable; signer not rotated")
		return
	}
	entry := signerEntry{Name: name, KID: kid, PublicKey: hex.EncodeToString(newPub), FromID: row.ID, At: time.Now().UTC().Format(time.RFC3339), By: p.Name, Handover: handover}
	lineage = append(append([]signerEntry(nil), lineage...), entry)
	next, _ := json.Marshal(lineage)
	// A compare-and-swap from the lineage this rotation read: of two rotations
	// racing from the same lineage exactly one is appended; the other is told
	// so and never signs (its hand-over row stays in the chain as a record of
	// an endorsement that did not take effect; the lineage decides who signs).
	if err := s.store.SwapSetting(ctx, settingSignerLineage, raw, string(next)); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "another rotation was activated first; retry")
			return
		}
		writeError(w, http.StatusServiceUnavailable, "rotation recorded in the chain but not activated; retry")
		return
	}
	if err := chain.SetSignKey(newKey); err != nil {
		writeError(w, http.StatusInternalServerError, "signer error")
		return
	}
	s.signer.mu.Lock()
	s.signer.name, s.signer.lineage, s.signer.at = name, lineage, time.Now()
	s.signer.mu.Unlock()
	if err := s.mustAudit(ctx, p.Name, ActionSignerRotated, fmt.Sprintf("kid:%s previous_kid:%s from_id:%d", kid, auditchain.KeyID(oldPub), row.ID)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the signer was rotated but not recorded in the trail")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kid": kid, "public_key": hex.EncodeToString(newPub), "from_id": row.ID, "lineage": lineage})
}
