package api

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/auth"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auditchain"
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
	settingSignerLineage = auditchain.SettingSignerLineage
	// custodySignSeed is the key-material name the program loads the first
	// signer from (internal/agents/program's custody); it is the lineage's root.
	custodySignSeed = auditchain.RootSignSeed
	// signerCacheTTL bounds how stale a replica's view of the lineage can be.
	signerCacheTTL = time.Second
)

// ActionSignerRotated is the primary-trail twin of store.ActionSignerRotated.
const ActionSignerRotated = store.ActionSignerRotated

// signerEntry is one link of the lineage: which sealed seed signs heads from
// which chain row on, endorsed by the previous signer (auditchain.LineageEntry,
// which evidence packs carry).
type signerEntry = auditchain.LineageEntry

func (s *Server) signerRoutes() {
	// Only administrators hold manage_users; rotating the signer is theirs.
	s.mux.Handle("POST /api/audit/signer/rotate", s.authz(auth.CapManageUsers, s.rotateSigner))
}

// newSigners keeps the broker's chain signing as the lineage says
// (auditchain.Signers, which the server's trail follows too since PAMv2's
// Phase 6): the lineage from the settings, a rotated seed from key material,
// opened with the vault.
func (s *Server) newSigners(c *auditchain.Chain) *auditchain.Signers {
	read := func(ctx context.Context) (string, error) {
		raw, err := s.store.GetSetting(ctx, settingSignerLineage)
		if errors.Is(err, store.ErrNotFound) {
			return "", nil
		}
		return raw, err
	}
	open := func(ctx context.Context, name string) (string, error) {
		sealed, err := s.store.GetKeyMaterial(ctx, name)
		if err != nil {
			return "", err
		}
		return s.vault.Decrypt(ctx, sealed, store.KeyMaterialAAD(name))
	}
	return auditchain.NewSigners(c, read, open, signerCacheTTL)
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
	s.signers.Forget()
	if _, err := s.signers.Sync(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "signer state unreadable")
		return
	}
	raw, lineage, err := s.signers.Lineage(ctx)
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
	s.signers.Signing(name, lineage)
	if err := s.mustAudit(ctx, p.Name, ActionSignerRotated, fmt.Sprintf("kid:%s previous_kid:%s from_id:%d", kid, auditchain.KeyID(oldPub), row.ID)); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; the signer was rotated but not recorded in the trail")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kid": kid, "public_key": hex.EncodeToString(newPub), "from_id": row.ID, "lineage": lineage})
}
