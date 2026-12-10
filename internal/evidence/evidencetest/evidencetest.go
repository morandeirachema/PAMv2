// Package evidencetest builds evidence packs for tests (PAMvMCP Phase 43)
// over a record in memory and a real chain: brokered calls with their
// arguments, signer rotations with their hand-over rows, and a Seal that
// selects a period the way the exporters do, with a hook to bend the body
// before it is signed.
//
// It was the agent broker's (internal/agents/evidence/evidencetest) until
// PAMv2's Phase 8, and kept a memstore of the agent broker's; it keeps a
// record of its own now, so the root's package imports nothing of
// internal/agents. A pack's verifier reads no action but the chain library's
// own (the signer's hand-over and the join), so the rows it writes for calls
// carry the labels below rather than a broker's vocabulary.
package evidencetest

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/evidence"
)

// The actions of the rows Call writes and of a call's outcome in a test. A
// verifier gives them no meaning; a scope selects by them like any other.
const (
	ActionCallRequested = "test.call.requested"
	ActionCallExecuted  = "test.call.executed"
)

// Builder holds the record a pack is cut from.
type Builder struct {
	t       testing.TB
	St      *Record
	Chain   *auditchain.Chain
	Lineage []auditchain.LineageEntry
}

// Record is the chain, the arguments its calls named and the primary trail:
// what an exporter reads. Ids are one sequence across the chain and the
// trail, as a store's are.
type Record struct {
	mu     sync.Mutex
	lastID int64
	chain  []auditchain.Event
	trail  []evidence.TrailRow
	args   map[string][]byte
}

func (r *Record) next() int64 { r.lastID++; return r.lastID }

// AppendChainLinked links a row to the head under the record's lock.
func (r *Record) AppendChainLinked(_ context.Context, link func(head *auditchain.Event) auditchain.Event) (auditchain.Event, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var head *auditchain.Event
	if n := len(r.chain); n > 0 {
		h := r.chain[n-1]
		head = &h
	}
	ev := link(head)
	ev.ID = r.next()
	ev.TS = time.Now().UTC()
	r.chain = append(r.chain, ev)
	return ev, nil
}

// ListChainAfter is the chain's rows after an id, in id order.
func (r *Record) ListChainAfter(_ context.Context, afterID int64, limit int) ([]auditchain.Event, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []auditchain.Event
	for _, ev := range r.chain {
		if ev.ID > afterID {
			out = append(out, ev)
			if limit > 0 && len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

// GetChainHead is the chain's last row, nil when it is empty.
func (r *Record) GetChainHead(context.Context) (*auditchain.Event, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.chain) == 0 {
		return nil, nil
	}
	h := r.chain[len(r.chain)-1]
	return &h, nil
}

// A Record is a chain store.
var _ auditchain.Store = (*Record)(nil)

// New starts an empty record under a fresh HMAC key and root signer.
func New(t testing.TB) *Builder {
	t.Helper()
	key := make([]byte, auditchain.KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	seed, _ := auditchain.GenerateSignSeedText()
	sk, err := auditchain.ParseSignSeedText(seed)
	if err != nil {
		t.Fatal(err)
	}
	st := &Record{args: map[string][]byte{}}
	c, err := auditchain.New(key, sk, st)
	if err != nil {
		t.Fatal(err)
	}
	pub := sk.Public().(ed25519.PublicKey)
	return &Builder{t: t, St: st, Chain: c, Lineage: []auditchain.LineageEntry{{Name: "audit_sign_seed", KID: auditchain.KeyID(pub), PublicKey: hex.EncodeToString(pub)}}}
}

// Root is the root signer's hex public key.
func (b *Builder) Root() string { return b.Lineage[0].PublicKey }

// Call appends a requested-call row naming the digest of args, which it
// stores, as the agent broker does.
func (b *Builder) Call(agent, tool string, args map[string]any) auditchain.Event {
	b.t.Helper()
	canon, _ := json.Marshal(args)
	sum := sha256.Sum256(canon)
	h := hex.EncodeToString(sum[:])
	b.St.mu.Lock()
	b.St.args[h] = canon
	b.St.mu.Unlock()
	return b.Row(agent, ActionCallRequested, fmt.Sprintf("call:%s tool:%s args_sha256:%s", h[:12], tool, h))
}

// Row appends one chain row.
func (b *Builder) Row(actor, action, detail string) auditchain.Event {
	b.t.Helper()
	ev, err := b.Chain.Append(context.Background(), auditchain.Event{Actor: actor, OnBehalfOf: "alice", Action: action, Detail: detail})
	if err != nil {
		b.t.Fatal(err)
	}
	return ev
}

// Audit appends one primary-trail row.
func (b *Builder) Audit(actor, action, detail string) {
	b.t.Helper()
	b.St.mu.Lock()
	defer b.St.mu.Unlock()
	b.St.trail = append(b.St.trail, evidence.TrailRow{ID: b.St.next(), TS: time.Now().UTC(), Actor: actor, Action: action, Detail: detail})
}

// Rotate hands the head signer over to a fresh key, as POST
// /api/audit/signer/rotate does: the hand-over row, the lineage, the switch.
func (b *Builder) Rotate() {
	b.t.Helper()
	seed, _ := auditchain.GenerateSignSeedText()
	sk, _ := auditchain.ParseSignSeedText(seed)
	pub := sk.Public().(ed25519.PublicKey)
	kid := auditchain.KeyID(pub)
	prev := b.Chain.PublicKey()
	sig := b.Chain.SignHandover(pub)
	row := b.Row("admin", auditchain.ActionSignerRotated, fmt.Sprintf("kid:%s public_key:%s previous_kid:%s name:%s handover_sig:%s", kid, hex.EncodeToString(pub), auditchain.KeyID(prev), "audit_sign_seed."+kid, sig))
	b.Lineage = append(b.Lineage, auditchain.LineageEntry{Name: "audit_sign_seed." + kid, KID: kid, PublicKey: hex.EncodeToString(pub), FromID: row.ID, Handover: sig})
	if err := b.Chain.SetSignKey(sk); err != nil {
		b.t.Fatal(err)
	}
}

// Mark is a moment between the rows before it and the rows after.
func (b *Builder) Mark() time.Time {
	time.Sleep(2 * time.Millisecond)
	m := time.Now().UTC()
	time.Sleep(2 * time.Millisecond)
	return m
}

// Seal cuts [from, to) as the exporters do and signs it with the signer in
// force; edit, when set, bends the body first (a buggy or lying exporter).
func (b *Builder) Seal(from, to time.Time, edit func(*evidence.Body)) []byte {
	b.t.Helper()
	ctx := context.Background()
	all, _ := b.St.ListChainAfter(ctx, 0, 0)
	rows := []evidence.ChainRow{}
	started := false
	for _, ev := range all {
		if !started && ev.TS.Before(from) {
			continue
		}
		started = true
		if !ev.TS.Before(to) {
			break
		}
		rows = append(rows, evidence.RowOf(ev))
	}
	b.St.mu.Lock()
	args := map[string]json.RawMessage{}
	for _, row := range rows {
		if m := argsRE.FindStringSubmatch(row.Detail); m != nil {
			if raw, ok := b.St.args[m[1]]; ok {
				args[m[1]] = raw
			}
		}
	}
	trail := []evidence.TrailRow{}
	started = false
	for _, ev := range b.St.trail {
		if !started && ev.TS.Before(from) {
			continue
		}
		started = true
		if !ev.TS.Before(to) {
			break
		}
		trail = append(trail, ev)
	}
	b.St.mu.Unlock()
	verified, _ := b.Chain.Verify(ctx, 0)
	head, _ := b.Chain.Head(ctx)
	body := evidence.Body{GeneratedAt: time.Now().UTC(), GeneratedBy: "auditor", Version: "test", From: from, To: to,
		Chain: evidence.Chain{Rows: rows, Verified: verified}, Arguments: args, Trail: evidence.Trail{Rows: trail},
		Head: head, Lineage: append([]auditchain.LineageEntry(nil), b.Lineage...), Posture: evidence.Posture{At: time.Now().UTC(), Reviews: evidence.ReviewPosture{Coverage: 1}}}
	if edit != nil {
		edit(&body)
	}
	file, _, err := evidence.Seal(body, b.Chain.SignEvidence)
	if err != nil {
		b.t.Fatal(err)
	}
	return file
}

var argsRE = regexp.MustCompile(`\bargs_sha256:([0-9a-f]{64})\b`)
