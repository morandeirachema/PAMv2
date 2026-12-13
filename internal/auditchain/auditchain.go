// Package auditchain is PAMv2's tamper-evident trail library (Phase 6): a
// keyed-HMAC hash chain over every recorded event plus an ed25519-signed head,
// with a signed signer handover and its lineage, and signed evidence. It was
// the agent broker's; the server's earlier chain formats, which it only
// verifies now, are its subpackage legacy. Each row's HMAC
// covers the previous row's HMAC and the row's semantic content, so an edit, a
// reorder or a mid-history deletion breaks the chain; the signed head, archived
// out of band, catches tail truncation, which a chain alone cannot.
//
// The timestamp is recorded but deliberately NOT covered, so a database
// precision round-trip cannot make honest history read as tampering.
package auditchain

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// KeySize is the HMAC key length.
const KeySize = 32

// GenerateKeyText returns a fresh HMAC key as standard-base64 text, the form
// PAM_AUDIT_HMAC_KEY carries and key custody stores.
func GenerateKeyText() (string, error) { return generateB64(KeySize) }

// GenerateSignSeedText returns a fresh ed25519 seed as standard-base64 text.
func GenerateSignSeedText() (string, error) { return generateB64(ed25519.SeedSize) }

func generateB64(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// ParseKeyText decodes a base64 HMAC key and checks its size.
func ParseKeyText(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != KeySize {
		return nil, fmt.Errorf("auditchain: HMAC key must be the base64 of %d bytes", KeySize)
	}
	return b, nil
}

// ParseSignSeedText decodes a base64 ed25519 seed into a private key.
func ParseSignSeedText(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.SeedSize {
		return nil, fmt.Errorf("auditchain: sign seed must be the base64 of %d bytes", ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// Chain appends and verifies events against a store.
type Chain struct {
	mu      sync.Mutex
	key     []byte
	signKey ed25519.PrivateKey
	st      Store
}

// New builds a Chain. The HMAC key must be KeySize bytes.
func New(key []byte, signKey ed25519.PrivateKey, st Store) (*Chain, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("auditchain: HMAC key must be %d bytes, got %d", KeySize, len(key))
	}
	if len(signKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("auditchain: invalid ed25519 signing key")
	}
	return &Chain{key: key, signKey: signKey, st: st}, nil
}

// PublicKey is the head signer's public key, for out-of-band verifiers.
func (c *Chain) PublicKey() ed25519.PublicKey { return c.signer().Public().(ed25519.PublicKey) }

// signer is the key heads are signed with right now, read under the lock so a
// rotation and a head signature never interleave.
func (c *Chain) signer() ed25519.PrivateKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.signKey
}

// SetSignKey switches the head signer (Phase 29, signer rotation). Rows are
// untouched: the HMAC key is not the signer, so verification of the chain
// itself does not change, only which public key a head from now on checks
// against.
func (c *Chain) SetSignKey(k ed25519.PrivateKey) error {
	if len(k) != ed25519.PrivateKeySize {
		return fmt.Errorf("auditchain: invalid ed25519 signing key")
	}
	c.mu.Lock()
	c.signKey = k
	c.mu.Unlock()
	return nil
}

// ActionSignerRotated is the chain row that hands the head signer over to a
// new key (PAMvMCP Phase 29): its detail names the new public key and the
// previous signer's endorsement (SignHandover), and its id is where the new
// signer starts. An evidence pack's verifier finds each lineage entry by it.
const ActionSignerRotated = "audit.signer_rotated"

// SignHandover endorses a successor's public key with the current signer: the
// signature the rotation row carries, so a verifier walking the lineage can
// check that each key was introduced by the one before it.
func (c *Chain) SignHandover(next ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(c.signer(), handoverMsg(next)))
}

// VerifyHandover checks a SignHandover signature by the previous signer.
func VerifyHandover(prev, next ed25519.PublicKey, sig string) bool {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return false
	}
	return ed25519.Verify(prev, handoverMsg(next), raw)
}

// handoverMsg is the domain-separated message a handover signature covers.
func handoverMsg(next ed25519.PublicKey) []byte {
	return append([]byte("pamvmcp-signer-handover\x00"), next...)
}

// LineageEntry is one link of the head signer's lineage (Phase 29): which
// sealed seed signs heads from which chain row on, endorsed by the previous
// signer. The lineage is stored oldest first; the last entry is the signer in
// force. Evidence packs carry it (Phase 43), so a verifier holding nothing but
// a key it trusts can follow every later key back to it.
type LineageEntry struct {
	Name      string `json:"name"`
	KID       string `json:"kid"`
	PublicKey string `json:"public_key"` // hex
	FromID    int64  `json:"from_id"`
	At        string `json:"at,omitempty"`
	By        string `json:"by,omitempty"`
	// Handover is the previous signer's base64 ed25519 signature over this
	// public key (VerifyHandover); empty for the root.
	Handover string `json:"handover_sig,omitempty"`
}

// VerifyLineage checks a lineage on its own: a root with no endorsement, every
// later key endorsed by the one before it, each kid the fingerprint of its key,
// and each key in force from a later chain row than the last. It returns the
// public keys by kid.
func VerifyLineage(lineage []LineageEntry) (map[string]ed25519.PublicKey, error) {
	if len(lineage) == 0 {
		return nil, fmt.Errorf("auditchain: empty signer lineage")
	}
	keys := make(map[string]ed25519.PublicKey, len(lineage))
	var prev ed25519.PublicKey
	for i, e := range lineage {
		raw, err := hex.DecodeString(e.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("auditchain: lineage entry %d: not an ed25519 public key", i)
		}
		pub := ed25519.PublicKey(raw)
		if KeyID(pub) != e.KID {
			return nil, fmt.Errorf("auditchain: lineage entry %d: kid %q is not its key's", i, e.KID)
		}
		switch {
		case i == 0 && e.Handover != "":
			return nil, fmt.Errorf("auditchain: the lineage root carries an endorsement")
		case i > 0 && !VerifyHandover(prev, pub, e.Handover):
			return nil, fmt.Errorf("auditchain: lineage entry %d (kid %s) is not endorsed by kid %s", i, e.KID, lineage[i-1].KID)
		case i > 0 && e.FromID <= lineage[i-1].FromID:
			return nil, fmt.Errorf("auditchain: lineage entry %d does not start after the one before it", i)
		}
		if _, dup := keys[e.KID]; dup {
			return nil, fmt.Errorf("auditchain: kid %s appears twice in the lineage", e.KID)
		}
		keys[e.KID] = pub
		prev = pub
	}
	return keys, nil
}

// SignEvidence signs an evidence pack's body with the current head signer
// (Phase 43) and returns the signer's kid with the signature. The message is
// domain-separated from heads and handovers, so no signature of one kind can
// be presented as another.
func (c *Chain) SignEvidence(body []byte) (kid, sig string) {
	sk := c.signer()
	return KeyID(sk.Public().(ed25519.PublicKey)), base64.StdEncoding.EncodeToString(ed25519.Sign(sk, evidenceMsg(body)))
}

// VerifyEvidence checks a SignEvidence signature.
func VerifyEvidence(pub ed25519.PublicKey, body []byte, sig string) bool {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, evidenceMsg(body), raw)
}

// evidenceMsg is the domain-separated message an evidence signature covers:
// the SHA-256 of the body's exact bytes.
func evidenceMsg(body []byte) []byte {
	sum := sha256.Sum256(body)
	return append([]byte("pamvmcp-evidence-pack\x00"), sum[:]...)
}

// KeyID is the short fingerprint of a public key used in signed heads.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// Append chains and persists ev. The HMAC is computed from the head the store
// reads back under its own append lock, never from a cached value, so
// concurrent writers cannot fork the chain.
func (c *Chain) Append(ctx context.Context, ev Event) (Event, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.AppendChainLinked(ctx, func(head *Event) Event {
		var prev []byte
		if head != nil {
			prev = head.HMAC
		}
		ev.HMAC = c.mac(prev, ev)
		ev.PrevHash = prev
		if ev.PrevHash == nil {
			ev.PrevHash = []byte{}
		}
		return ev
	})
}

// mac computes HMAC-SHA256(key, prev || canonical(ev)). The canonical form is a
// JSON array of the covered fields in fixed order — actor, on_behalf_of, action,
// detail, scope, and session_id + client when either is set; the timestamp and
// id are not covered (see the package comment).
func (c *Chain) mac(prev []byte, ev Event) []byte {
	m := hmac.New(sha256.New, c.key)
	m.Write(prev)
	fields := []string{ev.Actor, ev.OnBehalfOf, ev.Action, ev.Detail, ev.Scope}
	// Run provenance is covered whenever a row carries it. Rows written before
	// Phase 11 carry neither and keep their five-field form, so an upgrade does
	// not read as tampering; a seven-field and a five-field array never collide,
	// so blanking, adding or changing either column breaks the HMAC.
	if ev.SessionID != "" || ev.Client != "" {
		fields = append(fields, ev.SessionID, ev.Client)
	}
	canon, _ := json.Marshal(fields)
	m.Write(canon)
	return m.Sum(nil)
}

// verifyPage is how many rows Verify reads per store round trip.
const verifyPage = 1000

// VerifyResult reports a full chain verification.
type VerifyResult struct {
	OK        bool  `json:"ok"`
	BrokeAtID int64 `json:"broke_at_id"` // first event whose HMAC did not reproduce (0 = none)
	Count     int64 `json:"count"`
	// Truncated is set when a floor was requested and the highest id is below it.
	Truncated bool `json:"truncated"`
}

// Verify walks the chain oldest-first, recomputing every HMAC. With
// minLastID > 0 (an archived signed head's LastID) it also reports Truncated
// when the chain's highest id is below it.
func (c *Chain) Verify(ctx context.Context, minLastID int64) (VerifyResult, error) {
	// Walked in pages (gap G13), so a long chain never has to fit in memory and
	// a slow one does not hit a statement timeout in one query.
	res := VerifyResult{OK: true}
	var head []byte
	var maxID int64
	// A chain cut behind an anchor (PAMv2's Phase 17) is verified from it:
	// the first row kept links to the anchor's head, and a verified row of the
	// chain must name the anchor, or the anchor is not believed.
	var anchorThrough int64
	var anchorHead []byte
	anchored, named := false, true
	if a, ok := c.st.(Anchored); ok {
		through, h, ok, err := a.ChainAnchor(ctx)
		if err != nil {
			return VerifyResult{}, err
		}
		if ok {
			anchored, named, anchorThrough, anchorHead = true, false, through, h
			head, maxID = h, through
		}
	}
	first := true
	for {
		events, err := c.st.ListChainAfter(ctx, maxID, verifyPage)
		if err != nil {
			return VerifyResult{}, err
		}
		if len(events) == 0 {
			break
		}
		for _, ev := range events {
			res.Count++
			if !hmac.Equal(c.mac(head, ev), ev.HMAC) {
				res.OK, res.BrokeAtID = false, ev.ID
				return res, nil
			}
			if anchored && first && ev.ID <= anchorThrough {
				res.OK, res.BrokeAtID = false, ev.ID // a row the anchor says was cut
				return res, nil
			}
			first = false
			if anchored && ev.Action == ActionTrailCut && namesAnchor(ev.Detail, anchorThrough, anchorHead) {
				named = true
			}
			head = ev.HMAC
			if ev.ID > maxID {
				maxID = ev.ID
			}
		}
		if len(events) < verifyPage {
			break
		}
	}
	if anchored && !named {
		// No verified row names the anchor: it was not written by a cut.
		res.OK, res.BrokeAtID = false, anchorThrough+1
		return res, nil
	}
	if minLastID > 0 && maxID < minLastID {
		res.OK, res.Truncated = false, true
	}
	return res, nil
}

// SignAt signs a head of this chain at a row it names, as Head signs the
// current one: the head a cut was made behind (PAMv2's Phase 17), archived
// beside the pack of what was cut, which pam-server -verify-export -head
// checks it against.
func (c *Chain) SignAt(lastID int64, head []byte) SignedHead {
	sk := c.signer()
	return SignedHead{
		LastID: lastID,
		Head:   hex.EncodeToString(head),
		KID:    KeyID(sk.Public().(ed25519.PublicKey)),
		Sig:    base64.StdEncoding.EncodeToString(ed25519.Sign(sk, headMsg(lastID, head))),
		TS:     time.Now().UTC().Format(time.RFC3339),
	}
}

// SignedHead is the chain's current head, signed, for out-of-band archiving.
type SignedHead struct {
	LastID int64  `json:"last_id"`
	Head   string `json:"head"` // hex HMAC of the last event ("" at genesis)
	KID    string `json:"kid"`
	Sig    string `json:"sig"` // base64 ed25519 over headMsg(last_id, head)
	TS     string `json:"ts"`
}

// Head returns the current signed head.
func (c *Chain) Head(ctx context.Context) (SignedHead, error) { return c.HeadOf(ctx, c.st) }

// HeadOf signs the head of the chain another store holds with this chain's
// signer: how the one trail carries the head of a chain that joins it
// (PAMv2's Phase 6). It verifies with VerifyHead, as Head's does.
func (c *Chain) HeadOf(ctx context.Context, st Store) (SignedHead, error) {
	h, err := st.GetChainHead(ctx)
	if err != nil {
		return SignedHead{}, err
	}
	var lastID int64
	var head []byte
	if h != nil {
		lastID, head = h.ID, h.HMAC
	}
	sk := c.signer()
	return SignedHead{
		LastID: lastID,
		Head:   hex.EncodeToString(head),
		KID:    KeyID(sk.Public().(ed25519.PublicKey)),
		Sig:    base64.StdEncoding.EncodeToString(ed25519.Sign(sk, headMsg(lastID, head))),
		TS:     time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// VerifyHead checks a signed head against a public key.
func VerifyHead(pub ed25519.PublicKey, sh SignedHead) bool {
	head, err := hex.DecodeString(sh.Head)
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sh.Sig)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, headMsg(sh.LastID, head), sig)
}

// headMsg is the domain-separated message a head signature covers.
func headMsg(lastID int64, head []byte) []byte {
	msg := make([]byte, 0, 24+len(head))
	msg = append(msg, "pamvmcp-chain-head\x00"...)
	msg = binary.BigEndian.AppendUint64(msg, uint64(lastID)) // #nosec G115 -- ids are non-negative
	return append(msg, head...)
}
