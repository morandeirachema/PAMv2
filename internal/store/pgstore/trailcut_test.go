package pgstore_test

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestTheTrailIsCutOnPostgres is PAMv2's Phase 17 on PostgreSQL (migration
// 0094): a cut deletes the trail's rows through an id and keeps the anchor in
// one transaction, and the trail verifies from it once its cut row names it,
// rows written after included.
func TestTheTrailIsCutOnPostgres(t *testing.T) {
	dsn := scratchDB(t)
	ctx := context.Background()
	st, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	trail, err := auditchain.New(make([]byte, auditchain.KeySize), ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), st)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTrail(ctx, st, trail); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "ann", Action: "target.create", Detail: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	last, err := st.LastChainBefore(ctx, time.Now().Add(time.Hour))
	if err != nil || last == nil {
		t.Fatalf("the last row: %+v %v", last, err)
	}
	if _, _, ok, _ := st.ChainAnchor(ctx); ok {
		t.Fatal("an anchor before any cut")
	}
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "system-retention", Action: auditchain.ActionTrailCut, Detail: auditchain.CutDetail(last.ID, last.HMAC, "rows:5")}); err != nil {
		t.Fatal(err)
	}
	n, err := st.CutTrail(ctx, last.ID, last.HMAC)
	if err != nil || n < 4 {
		t.Fatalf("cut %d rows: %v", n, err)
	}
	if through, head, ok, err := st.ChainAnchor(ctx); err != nil || !ok || through != last.ID || string(head) != string(last.HMAC) {
		t.Fatalf("the anchor: %d %v %v", through, ok, err)
	}
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "ann", Action: "target.update", Detail: "later"}); err != nil {
		t.Fatal(err)
	}
	if res, err := trail.Verify(ctx, 0); err != nil || !res.OK || res.Count != 2 {
		t.Fatalf("verified from the anchor: %+v %v", res, err)
	}
}
