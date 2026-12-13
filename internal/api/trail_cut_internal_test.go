package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/evidence"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// trailServer is a server over a memory store whose audit trail is chained.
func trailServer(t *testing.T) (*Server, *memstore.Memstore, *auditchain.Chain) {
	t.Helper()
	ctx := context.Background()
	st := memstore.New()
	trail, err := auditchain.New(make([]byte, auditchain.KeySize), ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), st)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.OpenTrail(ctx, st, trail); err != nil {
		t.Fatal(err)
	}
	key, _ := vault.GenerateMasterKey()
	v, _ := vault.New(key)
	resolver, err := auth.NewResolver(st, "k", "")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, v, resolver, nil, Options{AuditTrail: trail})
	if err != nil {
		t.Fatal(err)
	}
	return srv, st, trail
}

// TestTheTrailIsCutBehindItsAnchor is PAMv2's Phase 17: with retention and an
// archive directory, the chained trail's aged rows are sealed as an evidence
// pack beside the head they end at, the cut is recorded, and the rows go; the
// trail then verifies from its anchor, the pack verifies offline against the
// head (pam-server -verify-export PACK -head HEAD), and an anchor no cut wrote
// is refused. A deployment that sets no retention, or no archive, keeps every
// row.
func TestTheTrailIsCutBehindItsAnchor(t *testing.T) {
	ctx := context.Background()
	srv, st, trail := trailServer(t)
	for i := 0; i < 5; i++ {
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "ann", Action: "target.create", Detail: "n:" + string(rune('a'+i))}); err != nil {
			t.Fatal(err)
		}
	}
	rows := func() []auditchain.Event {
		t.Helper()
		evs, err := st.ListChainAfter(ctx, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		return evs
	}
	before := len(rows())
	future := time.Now().Add(48 * time.Hour)

	// No retention, and retention without an archive: every row stays.
	srv.retentionPass(ctx, future, RetentionPolicy{AuditChained: true})
	srv.retentionPass(ctx, future, RetentionPolicy{AuditDays: 1, AuditChained: true})
	if n := len(rows()); n != before {
		t.Fatalf("without retention or an archive %d of %d rows remain", n, before)
	}

	dir := filepath.Join(t.TempDir(), "worm")
	srv.retentionPass(ctx, future, RetentionPolicy{AuditDays: 1, AuditChained: true, ArchiveDir: dir})
	after := rows()
	if len(after) == 0 || len(after) >= before {
		t.Fatalf("after the cut %d rows remain of %d", len(after), before)
	}
	if after[0].Action != auditchain.ActionTrailCut {
		t.Fatalf("the first row kept is %s, want the cut's own record", after[0].Action)
	}
	through, head, ok, err := st.ChainAnchor(ctx)
	if err != nil || !ok || after[0].ID <= through || !strings.HasPrefix(after[0].Detail, auditchain.CutDetail(through, head, "")) {
		t.Fatalf("the anchor %d %x %v %v, the cut's record %q", through, head, ok, err, after[0].Detail)
	}
	res, err := trail.Verify(ctx, 0)
	if err != nil || !res.OK {
		t.Fatalf("the cut trail does not verify from its anchor: %+v %v", res, err)
	}

	// The archive: a pack and the head it ends at, which verify together offline.
	packs, _ := filepath.Glob(filepath.Join(dir, "audit-cut-*.pack.json"))
	heads, _ := filepath.Glob(filepath.Join(dir, "audit-cut-*.head.json"))
	if len(packs) != 1 || len(heads) != 1 {
		t.Fatalf("archived: packs %v heads %v", packs, heads)
	}
	var out bytes.Buffer
	if ok, err := evidence.CheckFile(packs[0], evidence.FileArgs{Trust: []string{auditchain.KeyID(trail.PublicKey())}, Heads: heads}, &out); err != nil || !ok {
		t.Fatalf("the archive does not verify against its head: %v\n%s", err, out.String())
	}

	// Rows written after the cut verify with it.
	if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: "ann", Action: "target.update", Detail: "later"}); err != nil {
		t.Fatal(err)
	}
	if res, err := trail.Verify(ctx, 0); err != nil || !res.OK {
		t.Fatalf("after a later row: %+v %v", res, err)
	}
	// An anchor no cut wrote (another head) is not believed.
	if _, err := st.CutTrail(ctx, through, append([]byte{1}, head[1:]...)); err != nil {
		t.Fatal(err)
	}
	if res, _ := trail.Verify(ctx, 0); res.OK {
		t.Fatal("a forged anchor verified")
	}
}
