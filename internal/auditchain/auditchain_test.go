package auditchain

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/morandeirachema/pamvmcp/internal/store"
	"github.com/morandeirachema/pamvmcp/internal/store/memstore"
)

func newChain(t *testing.T) (*Chain, *memstore.Memstore) {
	t.Helper()
	kt, _ := GenerateKeyText()
	key, err := ParseKeyText(kt)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := GenerateSignSeedText()
	sk, err := ParseSignSeedText(st)
	if err != nil {
		t.Fatal(err)
	}
	ms := memstore.New()
	c, err := New(key, sk, ms)
	if err != nil {
		t.Fatal(err)
	}
	return c, ms
}

func TestAppendVerifyTamper(t *testing.T) {
	c, ms := newChain(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := c.Append(ctx, store.ChainEvent{Actor: "bot", OnBehalfOf: "alice", Action: "broker.tool_call.executed", Detail: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	res, err := c.Verify(ctx, 0)
	if err != nil || !res.OK || res.Count != 5 {
		t.Fatalf("%+v %v", res, err)
	}
	head, _ := c.Head(ctx)
	if !VerifyHead(c.PublicKey(), head) || head.LastID != 5 {
		t.Fatalf("head does not verify: %+v", head)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if VerifyHead(other, head) {
		t.Fatal("head verified under a stranger's key")
	}

	// Edit row 3's content behind the chain's back.
	evs, _ := ms.ListChain(ctx, 0)
	edited := evs[2]
	edited.Detail = "forged"
	// memstore has no edit API; rebuild through the linked append path is not
	// possible either, so poke the slice via a fresh store that replays rows.
	ms2 := memstore.New()
	for i, ev := range evs {
		row := ev
		if i == 2 {
			row = edited
		}
		_, _ = ms2.AppendChainLinked(ctx, func(*store.ChainEvent) store.ChainEvent { return row })
	}
	c2, _ := New(c.key, c.signKey, ms2)
	res, _ = c2.Verify(ctx, 0)
	if res.OK || res.BrokeAtID == 0 {
		t.Fatalf("edit not detected: %+v", res)
	}

	// Truncation: fewer rows than the archived head claims.
	ms3 := memstore.New()
	for _, ev := range evs[:3] {
		row := ev
		_, _ = ms3.AppendChainLinked(ctx, func(*store.ChainEvent) store.ChainEvent { return row })
	}
	c3, _ := New(c.key, c.signKey, ms3)
	res, _ = c3.Verify(ctx, head.LastID)
	if res.OK || !res.Truncated {
		t.Fatalf("truncation not detected: %+v", res)
	}
}

func TestBadKeys(t *testing.T) {
	if _, err := ParseKeyText("c2hvcnQ="); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := ParseSignSeedText("bm9wZQ=="); err == nil {
		t.Fatal("short seed accepted")
	}
}
