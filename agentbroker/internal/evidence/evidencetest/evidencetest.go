// Package evidencetest builds evidence packs for tests (Phase 43) over a
// memstore and a real chain: brokered calls with their arguments, signer
// rotations with their hand-over rows, and a Seal that selects a period the
// way the server does, with a hook to bend the body before it is signed.
package evidencetest

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/evidence"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// Builder holds the record a pack is cut from.
type Builder struct {
	t       testing.TB
	St      *memstore.Memstore
	Chain   *auditchain.Chain
	Lineage []auditchain.LineageEntry
}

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
	st := memstore.New()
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
// stores, as the broker does.
func (b *Builder) Call(agent, tool string, args map[string]any) store.ChainEvent {
	b.t.Helper()
	canon, _ := json.Marshal(args)
	sum := sha256.Sum256(canon)
	h := hex.EncodeToString(sum[:])
	if err := b.St.PutCallArgs(context.Background(), h, canon); err != nil {
		b.t.Fatal(err)
	}
	return b.Row(agent, store.ActionToolCallRequested, fmt.Sprintf("call:%s tool:%s args_sha256:%s", h[:12], tool, h))
}

// Row appends one chain row.
func (b *Builder) Row(actor, action, detail string) store.ChainEvent {
	b.t.Helper()
	ev, err := b.Chain.Append(context.Background(), store.ChainEvent{Actor: actor, OnBehalfOf: "alice", Action: action, Detail: detail})
	if err != nil {
		b.t.Fatal(err)
	}
	return ev
}

// Audit appends one primary-trail row.
func (b *Builder) Audit(actor, action, detail string) {
	b.t.Helper()
	if err := b.St.AppendAudit(context.Background(), &store.AuditEvent{Actor: actor, Action: action, Detail: detail}); err != nil {
		b.t.Fatal(err)
	}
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
	row := b.Row("admin", store.ActionSignerRotated, fmt.Sprintf("kid:%s public_key:%s previous_kid:%s name:%s handover_sig:%s", kid, hex.EncodeToString(pub), auditchain.KeyID(prev), "audit_sign_seed."+kid, sig))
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

// Seal cuts [from, to) as the server does and signs it with the signer in
// force; edit, when set, bends the body first (a buggy or lying exporter).
func (b *Builder) Seal(from, to time.Time, edit func(*evidence.Body)) []byte {
	b.t.Helper()
	ctx := context.Background()
	all, _ := b.St.ListChain(ctx, 0)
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
	args := map[string]json.RawMessage{}
	for _, row := range rows {
		if m := argsRE.FindStringSubmatch(row.Detail); m != nil {
			if raw, err := b.St.GetCallArgs(ctx, m[1]); err == nil {
				args[m[1]] = raw
			}
		}
	}
	trail := []store.AuditEvent{}
	evs, _ := b.St.ListAuditAfter(ctx, 0, store.MaxAuditPage)
	started = false
	for _, ev := range evs {
		if !started && ev.TS.Before(from) {
			continue
		}
		started = true
		if !ev.TS.Before(to) {
			break
		}
		trail = append(trail, ev)
	}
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
