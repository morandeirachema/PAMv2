package trail_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	agentmem "github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/agents/store/trail"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	servermem "github.com/morandeirachema/pamv2/internal/store/memstore"
)

// joined is an agent broker's store with a history, joined to a server's one
// trail that already holds rows of its own.
type joined struct {
	own      *agentmem.Memstore
	srv      *servermem.Memstore
	ownChain *auditchain.Chain
	trail    *auditchain.Chain
	join     trail.Join
	st       *trail.Store
}

func setup(t *testing.T) *joined {
	t.Helper()
	ctx := context.Background()
	key := make([]byte, auditchain.KeySize)
	for i := range key {
		key[i] = byte(i + 3)
	}
	sk := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	j := &joined{own: agentmem.New(), srv: servermem.New()}

	// The agent broker's history: primary rows, and a chain with a run that
	// parks a call (run-x, decided after the join) and one that ends before.
	var err error
	if j.ownChain, err = auditchain.New(key, sk, j.own); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := j.own.AppendAudit(ctx, &store.AuditEvent{Actor: "admin", Action: "grant.create", Detail: "n:" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, ev := range []auditchain.Event{
		{Actor: "bot", OnBehalfOf: "alice", Action: store.ActionToolCallExecuted, Detail: "tool:ssh_exec", SessionID: "run-old", Client: "cc/1"},
		{Actor: "bot", OnBehalfOf: "alice", Action: store.ActionToolCallPending, Detail: "call:c1 tool:ssh_exec", SessionID: "run-x", Client: "cc/1"},
		{Actor: "bot", OnBehalfOf: "alice", Action: store.ActionToolCallDenied, Detail: "tool:winrm_exec", SessionID: "run-x"},
	} {
		if _, err := j.ownChain.Append(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	// The server's trail, with rows of its own before the join.
	if j.trail, err = auditchain.New(key, sk, j.srv); err != nil {
		t.Fatal(err)
	}
	if err := serverstore.OpenTrail(ctx, j.srv, j.trail); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := j.srv.AppendAudit(ctx, &serverstore.AuditEvent{Actor: "ops", Action: "target.create", Detail: "server row"}); err != nil {
			t.Fatal(err)
		}
	}

	var wrote bool
	if j.join, wrote, err = trail.Open(ctx, j.own, j.srv, j.trail); err != nil || !wrote {
		t.Fatalf("Open: %+v %v %v", j.join, wrote, err)
	}
	j.st = trail.Over(j.own, j.srv, j.join)
	return j
}

// TestJoin: the joining row is written once, names the agent broker's last
// primary row and its chain's head, signed by the trail's signer, and sits
// above every id of both its own tables.
func TestJoin(t *testing.T) {
	ctx := context.Background()
	j := setup(t)
	ownAudit, _ := j.own.ListAudit(ctx, 1)
	ownHead, _ := j.own.GetChainHead(ctx)
	if j.join.AuditBefore != ownAudit[0].ID || j.join.ChainBefore != ownHead.ID || hex.EncodeToString(j.join.ChainHead) != hex.EncodeToString(ownHead.HMAC) {
		t.Fatalf("the join names %+v; own's last row %d, chain head %d", j.join, ownAudit[0].ID, ownHead.ID)
	}
	if j.join.ID <= max(j.join.AuditBefore, j.join.ChainBefore) {
		t.Fatalf("the joining row %d is not above own's ids", j.join.ID)
	}
	again, wrote, err := trail.Open(ctx, j.own, j.srv, j.trail)
	if err != nil || wrote || again.ID != j.join.ID || again.AuditBefore != j.join.AuditBefore || again.ChainBefore != j.join.ChainBefore {
		t.Fatalf("a second Open: %+v %v %v", again, wrote, err)
	}
	rows, err := j.srv.FindChain(ctx, serverstore.ChainQuery{Action: serverstore.TrailJoinedAction})
	if err != nil || len(rows) != 1 {
		t.Fatalf("joining rows: %d %v", len(rows), err)
	}
	// The detail's signed head verifies under the trail's key.
	var sh auditchain.SignedHead
	for _, f := range strings.Fields(rows[0].Detail) {
		k, v, _ := strings.Cut(f, ":")
		switch k {
		case "broker_chain_before":
			id, h, _ := strings.Cut(v, ":")
			sh.LastID, _ = strconv.ParseInt(id, 10, 64)
			sh.Head = h
		case "kid":
			sh.KID = v
		case "sig":
			sh.Sig = v
		}
	}
	if sh.LastID != ownHead.ID || !auditchain.VerifyHead(j.trail.PublicKey(), sh) || sh.KID != auditchain.KeyID(j.trail.PublicKey()) {
		t.Fatalf("the joining row's signed head does not verify: %+v", sh)
	}
	if !auditchain.Joins(rows[0].Action, rows[0].Detail, ownHead.ID, ownHead.HMAC) || auditchain.Joins(rows[0].Action, rows[0].Detail, ownHead.ID, []byte("x")) {
		t.Fatal("Joins does not read the link from own's head to the joining row")
	}
	// Both chains verify whole.
	for name, c := range map[string]*auditchain.Chain{"trail": j.trail, "own": j.ownChain} {
		if res, err := c.Verify(ctx, 0); err != nil || !res.OK {
			t.Fatalf("the %s chain: %+v %v", name, res, err)
		}
	}
}

// TestWritesGoToTheTrail: the agent broker's rows after the join are the one
// trail's, chained; its own tables gain none.
func TestWritesGoToTheTrail(t *testing.T) {
	ctx := context.Background()
	j := setup(t)
	before, _ := j.own.ListAudit(ctx, 1000)
	ownHead, _ := j.own.GetChainHead(ctx)

	ev := &store.AuditEvent{Actor: "admin", Action: "agent.create", Detail: "name:bot"}
	if err := j.st.AppendAudit(ctx, ev); err != nil || ev.ID <= j.join.ID || ev.TS.IsZero() {
		t.Fatalf("AppendAudit: %+v %v", ev, err)
	}
	row, err := j.st.AppendChainLinked(ctx, func(h *store.ChainEvent) store.ChainEvent {
		return store.ChainEvent{Actor: "bot", Action: "direct", PrevHash: h.HMAC, HMAC: []byte("not a real mac")}
	})
	if err != nil || row.ID <= ev.ID {
		t.Fatalf("AppendChainLinked: %+v %v", row, err)
	}
	if h, _ := j.st.GetChainHead(ctx); h == nil || h.ID != row.ID {
		t.Fatalf("GetChainHead is the trail's: %+v", h)
	}
	after, _ := j.own.ListAudit(ctx, 1000)
	if oh, _ := j.own.GetChainHead(ctx); len(after) != len(before) || oh.ID != ownHead.ID {
		t.Fatal("a row went to the agent broker's own tables after the join")
	}
	got, err := j.srv.ListAudit(ctx, 2)
	if err != nil || got[1].ID != ev.ID || got[1].Chain != serverstore.ChainTrail {
		t.Fatalf("the primary row in the trail: %+v %v", got, err)
	}
}

// TestReadersReadAcrossTheJoin: own's rows, then the trail's from the joining
// row on (the server's rows before it are not the agent broker's), in one
// rising sequence of ids that a cursor walks without a gap or a repeat.
func TestReadersReadAcrossTheJoin(t *testing.T) {
	ctx := context.Background()
	j := setup(t)
	if err := j.st.AppendAudit(ctx, &store.AuditEvent{Actor: "admin", Action: "grant.create", Detail: "after"}); err != nil {
		t.Fatal(err)
	}
	for _, e := range []auditchain.Event{
		{Actor: "bot", OnBehalfOf: "alice", Action: store.ActionApprovalGranted, Detail: "call:c1 decider:carol", SessionID: "run-x"},
		{Actor: "bot", OnBehalfOf: "alice", Action: store.ActionToolCallExecuted, Detail: "call:c1 tool:ssh_exec", SessionID: "run-x", Client: "cc/2"},
		{Actor: "bot", OnBehalfOf: "bob", Action: store.ActionToolCallExecuted, Detail: "tool:ssh_exec", SessionID: "run-new"},
	} {
		if _, err := j.trail.Append(ctx, e); err != nil {
			t.Fatal(err)
		}
	}

	// The primary trail forward, in pages of two.
	var walked []int64
	var cursor int64
	for page := 0; page < 20; page++ {
		rows, err := j.st.ListAuditAfter(ctx, cursor, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			if r.ID <= cursor {
				t.Fatalf("ListAuditAfter went back: %d after %d", r.ID, cursor)
			}
			cursor = r.ID
			walked = append(walked, r.ID)
		}
	}
	ownRows, _ := j.own.ListAudit(ctx, 1000)
	trailRows, _ := j.srv.AuditSince(ctx, j.join.ID-1, 1000)
	if want := len(ownRows) + len(trailRows); len(walked) != want {
		t.Fatalf("the walk read %d rows, want %d (own %d, trail from the join %d)", len(walked), want, len(ownRows), len(trailRows))
	}
	if walked[len(ownRows)] != j.join.ID {
		t.Fatalf("the walk leaves own at the joining row: %v (join %d)", walked, j.join.ID)
	}
	if n, head, err := j.st.AuditBacklog(ctx, 0, 1000); err != nil || n != len(walked) || head != walked[len(walked)-1] {
		t.Fatalf("AuditBacklog: %d %d %v (walked %d)", n, head, err, len(walked))
	}
	if n, _, _ := j.st.AuditBacklog(ctx, walked[2], 1000); n != len(walked)-3 {
		t.Fatalf("AuditBacklog from inside own: %d", n)
	}
	newest, err := j.st.ListAudit(ctx, 1000)
	if err != nil || len(newest) != len(walked) || newest[0].ID != walked[len(walked)-1] || newest[len(newest)-1].ID != walked[0] {
		t.Fatalf("ListAudit: %d rows %v", len(newest), err)
	}
	for _, r := range newest {
		if r.Detail == "server row" {
			t.Fatal("ListAudit read the server's rows from before the join")
		}
	}
	if n, err := j.st.CountAuditActions(ctx, "admin", []string{"grant.create"}, time.Now().Add(-time.Hour)); err != nil || n != 6 {
		t.Fatalf("CountAuditActions across the join: %d %v", n, err)
	}

	// One action's rows across the join (PAMv2's Phase 36), newest first, and
	// none of the server's from before it.
	audited, err := j.st.FindAudit(ctx, store.ChainQuery{Action: "grant.create", Since: time.Now().Add(-time.Hour)})
	if err != nil || len(audited) != 6 || audited[0].Detail != "after" || audited[1].Detail != "n:4" || audited[5].Detail != "n:0" {
		t.Fatalf("FindAudit across the join: %+v %v", audited, err)
	}
	if audited, err = j.st.FindAudit(ctx, store.ChainQuery{Action: "grant.create", Since: time.Now().Add(-time.Hour), Limit: 2}); err != nil || len(audited) != 2 || audited[1].Detail != "n:4" {
		t.Fatalf("FindAudit, bounded across the join: %+v %v", audited, err)
	}
	if audited, err = j.st.FindAudit(ctx, store.ChainQuery{Action: "target.create", Since: time.Now().Add(-time.Hour)}); err != nil || len(audited) != 0 {
		t.Fatalf("FindAudit read the server's rows from before the join: %+v %v", audited, err)
	}

	// The chain forward, in pages of two, and whole.
	var chain []store.ChainEvent
	cursor = 0
	for page := 0; page < 20; page++ {
		rows, err := j.st.ListChainAfter(ctx, cursor, 2)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			if r.ID <= cursor {
				t.Fatalf("ListChainAfter went back: %d after %d", r.ID, cursor)
			}
			cursor = r.ID
		}
		chain = append(chain, rows...)
	}
	whole, err := j.st.ListChain(ctx, 0)
	if err != nil || len(whole) != len(chain) || len(chain) < 7 || chain[3].ID != j.join.ID || !auditchain.Joins(chain[3].Action, chain[3].Detail, chain[2].ID, chain[2].HMAC) {
		t.Fatalf("the chain across the join: %d paged, %d whole %v", len(chain), len(whole), err)
	}
	between, err := j.st.ListChainBetween(ctx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), 0, 0)
	if err != nil || len(between) != len(chain) {
		t.Fatalf("ListChainBetween: %d %v", len(between), err)
	}
	if two, _ := j.st.ListChainBetween(ctx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), chain[1].ID, 2); len(two) != 2 || two[1].ID != j.join.ID {
		t.Fatalf("ListChainBetween across the join: %+v", two)
	}

	// A run that began before the join is one run.
	run, err := j.st.ListChainBySession(ctx, "run-x")
	if err != nil || len(run) != 4 || run[0].Action != store.ActionToolCallPending || run[3].Client != "cc/2" {
		t.Fatalf("run-x: %+v %v", run, err)
	}
	if n, err := j.st.CountChainActions(ctx, "bot", []string{store.ActionToolCallExecuted, store.ActionToolCallDenied}, time.Now().Add(-time.Hour)); err != nil || n != 4 {
		t.Fatalf("CountChainActions across the join: %d %v", n, err)
	}
	found, err := j.st.FindChain(ctx, store.ChainQuery{Action: store.ActionToolCallExecuted, Actor: "bot"})
	if err != nil || len(found) != 3 || found[0].SessionID != "run-new" || found[2].SessionID != "run-old" {
		t.Fatalf("FindChain, newest first across the join: %+v %v", found, err)
	}
	if one, _ := j.st.FindChain(ctx, store.ChainQuery{Action: store.ActionToolCallPending, Contains: []string{"call:c1"}}); len(one) != 1 || one[0].ID >= j.join.ID {
		t.Fatalf("FindChain of a row from before the join: %+v", one)
	}

	runs, err := j.st.ListRuns(ctx, 0)
	if err != nil || len(runs) != 3 || runs[2].SessionID != "run-old" {
		t.Fatalf("ListRuns: %+v %v", runs, err)
	}
	for _, r := range runs {
		if r.SessionID == "run-x" && (r.Events != 4 || r.Pending != 0 || r.Executed != 1 || r.Denied != 1 || r.Client != "cc/2" || r.Owner != "alice") {
			t.Fatalf("run-x is counted whole across the join: %+v", r)
		}
	}
	if top, _ := j.st.ListRuns(ctx, 1); len(top) != 1 || top[0].SessionID == "run-old" {
		t.Fatalf("ListRuns(1): %+v", top)
	}
}
