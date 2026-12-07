package storetest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/store"
)

// RunTrailContract holds a store to the one trail (PAMv2's Phase 6, step 3a)
// on a fresh store: the keyed chain written before stays verifiable and keeps
// its head; the trail opens once, naming that head; every row after is the
// trail's, its library columns round-tripping; the chain library verifies it
// whole; and a row its key did not chain is found.
func RunTrailContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()

	// The server's keyed chain from before.
	st.EnableAuditChain(testAuditKey())
	for _, a := range []string{"before.one", "before.two"} {
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "alice", Action: a, Detail: "d"}); err != nil {
			t.Fatalf("AppendAudit (keyed): %v", err)
		}
	}
	before, err := st.GetAuditHead(ctx)
	if err != nil || before == nil || before.Chain != store.ChainKeyed {
		t.Fatalf("the keyed chain's head: %+v %v", before, err)
	}

	key := make([]byte, auditchain.KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	_, signKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := auditchain.New(key, signKey, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTrail(ctx, st, c); err != nil {
		t.Fatalf("OpenTrail: %v", err)
	}
	e := &store.AuditEvent{Actor: "bot", OnBehalfOf: "alice", Action: "broker.tool_call.executed", Detail: "exit:0",
		Scope: "web-01", SessionID: "run-1", Client: "claude-code/2"}
	if err := st.AppendAudit(ctx, e); err != nil || e.Chain != store.ChainTrail || len(e.HMAC) == 0 || e.ID == 0 {
		t.Fatalf("AppendAudit into the trail: %+v %v", e, err)
	}
	head, err := st.GetChainHead(ctx)
	if err != nil || head == nil || head.ID != e.ID || head.OnBehalfOf != "alice" || head.Scope != "web-01" ||
		head.SessionID != "run-1" || head.Client != "claude-code/2" {
		t.Fatalf("GetChainHead: %+v %v", head, err)
	}
	// The audit reads return the trail's columns, in both stores.
	if l, err := st.ListAudit(ctx, 1); err != nil || len(l) != 1 || l[0].ID != e.ID || l[0].Chain != store.ChainTrail ||
		l[0].OnBehalfOf != "alice" || l[0].Scope != "web-01" || l[0].SessionID != "run-1" || l[0].Client != "claude-code/2" {
		t.Fatalf("ListAudit: %+v %v", l, err)
	}
	if l, err := st.AuditSince(ctx, before.ID, 10); err != nil || len(l) != 2 || l[0].Chain != store.ChainTrail || l[1].SessionID != "run-1" {
		t.Fatalf("AuditSince: %+v %v", l, err)
	}
	if got, err := st.LatestAuditByAction(ctx, "before.two"); err != nil || got == nil || got.Chain != store.ChainKeyed {
		t.Fatalf("LatestAuditByAction: %+v %v", got, err)
	}
	rows, err := st.ListChainAfter(ctx, 0, 0)
	if err != nil || len(rows) != 2 || rows[0].Action != store.TrailOpenedAction || rows[1].ID != e.ID {
		t.Fatalf("ListChainAfter: %+v %v", rows, err)
	}
	if want := "chain_before:" + strconv.FormatInt(before.ID, 10) + ":" + hex.EncodeToString(before.HMAC); rows[0].Detail != want {
		t.Fatalf("the opening row names %q, want %q", rows[0].Detail, want)
	}
	if one, err := st.ListChainAfter(ctx, rows[0].ID, 1); err != nil || len(one) != 1 || one[0].ID != e.ID {
		t.Fatalf("ListChainAfter (after the first, one): %+v %v", one, err)
	}
	if res, err := c.Verify(ctx, 0); err != nil || !res.OK || res.Count != 2 {
		t.Fatalf("the trail does not verify: %+v %v", res, err)
	}
	// The keyed chain is as it was: it verifies, and its head did not move.
	if ok, brokeAt, err := st.VerifyAuditChain(ctx); err != nil || !ok || brokeAt != 0 {
		t.Fatalf("the keyed chain after the trail opened: %v %d %v", ok, brokeAt, err)
	}
	if h, err := st.GetAuditHead(ctx); err != nil || h == nil || h.ID != before.ID {
		t.Fatalf("the keyed chain's head moved: %+v %v", h, err)
	}
	// Opening an open trail only sets the chain: no second opening row.
	if err := store.OpenTrail(ctx, st, c); err != nil {
		t.Fatal(err)
	}
	if again, _ := st.ListChainAfter(ctx, 0, 0); len(again) != 2 {
		t.Fatalf("a second opening row: %d rows", len(again))
	}
	// SetTrail on its own, as OpenTrail ends: the next row is the trail's.
	st.SetTrail(c)
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "alice", Action: "after.set"}); err != nil {
		t.Fatal(err)
	}
	if res, err := c.Verify(ctx, 0); err != nil || !res.OK || res.Count != 3 {
		t.Fatalf("the trail after SetTrail: %+v %v", res, err)
	}
	// A row the trail's key did not chain is found.
	forged, err := st.AppendChainLinked(ctx, func(h *auditchain.Event) auditchain.Event {
		return auditchain.Event{Actor: "mallory", Action: "audit.edited", Detail: "x", PrevHash: h.HMAC, HMAC: []byte(strings.Repeat("x", 32))}
	})
	if err != nil {
		t.Fatalf("AppendChainLinked: %v", err)
	}
	if res, err := c.Verify(ctx, 0); err != nil || res.OK || res.BrokeAtID != forged.ID {
		t.Fatalf("a forged row: %+v %v", res, err)
	}
}
