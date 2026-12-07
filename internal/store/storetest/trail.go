package storetest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"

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
	trailReads(t, st)

	// The old broker's frozen chain (PAMv2's Phase 6): nothing to name while
	// it is empty; then the trail names its head once.
	if h, err := st.GetBrokerAuditHead(ctx); err != nil || h != nil {
		t.Fatalf("the old chain is not empty on a fresh store: %+v %v", h, err)
	}
	if err := store.JoinFrozenChain(ctx, st, c); err != nil {
		t.Fatalf("JoinFrozenChain (no old chain): %v", err)
	}
	if rows, _ := st.FindChain(ctx, store.ChainQuery{Action: store.TrailJoinedAction}); len(rows) != 0 {
		t.Fatalf("a joining row for an empty old chain: %+v", rows)
	}
	old, err := st.AppendBrokerAuditLinked(ctx, func(h *store.BrokerAuditEvent) store.BrokerAuditEvent {
		prev := []byte{} // the first link is empty, never NULL, as the old broker wrote it
		if h != nil {
			prev = h.HMAC
		}
		return store.BrokerAuditEvent{Actor: "agent", Action: "broker.tool_call.executed", PrevHash: prev, HMAC: []byte(strings.Repeat("h", 32))}
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := store.JoinFrozenChain(ctx, st, c); err != nil {
			t.Fatalf("JoinFrozenChain: %v", err)
		}
	}
	joined, err := st.FindChain(ctx, store.ChainQuery{Action: store.TrailJoinedAction})
	if want := store.FrozenChainField + ":" + strconv.FormatInt(old.ID, 10) + ":" + hex.EncodeToString(old.HMAC); err != nil || len(joined) != 1 || joined[0].Detail != want {
		t.Fatalf("the old chain's head in the trail: %+v %v (want %q)", joined, err, want)
	}
	if res, err := c.Verify(ctx, 0); err != nil || !res.OK {
		t.Fatalf("the trail after the old chain's head: %+v %v", res, err)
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

// trailReads holds the agent broker's reads of the trail (store.TrailReadStore):
// a run made of its calls, found by action, actor and detail, counted, and
// summarized; the backlog after an id.
func trailReads(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	start := time.Now().Add(-time.Minute)
	for _, e := range []store.AuditEvent{
		{Actor: "bot", OnBehalfOf: "alice", Action: store.RunActionPending, Detail: "target:web-01", SessionID: "run-7", Client: "c/1"},
		{Actor: "bot", OnBehalfOf: "alice", Action: store.RunActionExecuted, Detail: "target:web-01 exit:0", SessionID: "run-7"},
		{Actor: "bot", OnBehalfOf: "alice", Action: store.RunActionDenied, Detail: "target:db-01", SessionID: "run-7"},
		// A decision is chained as the agent's, for its owner, the decider in the detail.
		{Actor: "bot", OnBehalfOf: "alice", Action: "broker.approval.granted", Detail: "call decider:carol", SessionID: "run-7"},
		{Actor: "other", Action: store.RunActionExecuted, Detail: "target:web-01", SessionID: "run-8"},
		// An approver's denial settles the parked call and is a denial.
		{Actor: "bot", OnBehalfOf: "alice", Action: store.RunActionPending, Detail: "target:db-02", SessionID: "run-9"},
		{Actor: "bot", OnBehalfOf: "alice", Action: store.RunActionApprovalDenied, Detail: "call decider:carol", SessionID: "run-9"},
	} {
		e := e
		if err := st.AppendAudit(ctx, &e); err != nil {
			t.Fatalf("AppendAudit: %v", err)
		}
	}
	if rows, err := st.ListChainBySession(ctx, "run-7"); err != nil || len(rows) != 4 || rows[0].Action != store.RunActionPending {
		t.Fatalf("ListChainBySession: %+v %v", rows, err)
	}
	if rows, err := st.ListChainBySession(ctx, ""); err != nil || len(rows) != 0 {
		t.Fatalf("ListChainBySession of no run: %+v %v", rows, err)
	}
	if rows, err := st.ListChain(ctx, 2); err != nil || len(rows) != 2 || rows[0].Action != store.TrailOpenedAction {
		t.Fatalf("ListChain: %+v %v", rows, err)
	}
	found, err := st.FindChain(ctx, store.ChainQuery{Action: store.RunActionExecuted, Since: start, Contains: []string{"web-01"}})
	if err != nil || len(found) != 2 || found[0].Actor != "other" {
		t.Fatalf("FindChain (newest first): %+v %v", found, err)
	}
	if found, _ := st.FindChain(ctx, store.ChainQuery{Action: store.RunActionExecuted, Actor: "bot", SessionID: "run-7", Since: start, Contains: []string{"exit:0"}}); len(found) != 1 {
		t.Fatalf("FindChain (narrowed): %+v", found)
	}
	// run-1's call, from before, counts too.
	if n, err := st.CountChainActions(ctx, "bot", []string{store.RunActionExecuted, store.RunActionDenied}, start); err != nil || n != 3 {
		t.Fatalf("CountChainActions: %d %v", n, err)
	}
	if n, err := st.CountAuditActions(ctx, "alice", []string{"before.one", "before.two"}, start); err != nil || n != 2 {
		t.Fatalf("CountAuditActions (every chain): %d %v", n, err)
	}
	runs, err := st.ListRuns(ctx, 0)
	if err != nil || len(runs) != 4 {
		t.Fatalf("ListRuns: %+v %v", runs, err)
	}
	var seven, nine store.RunSummary
	for _, r := range runs {
		switch r.SessionID {
		case "run-7":
			seven = r
		case "run-9":
			nine = r
		}
	}
	if nine.Pending != 0 || nine.Denied != 1 {
		t.Fatalf("run-9: a parked call an approver denied must be settled and denied: %+v", nine)
	}
	if seven.Agent != "bot" || seven.Owner != "alice" || seven.Client != "c/1" || seven.Events != 4 ||
		seven.Executed != 1 || seven.Denied != 1 || seven.Pending != 0 {
		t.Fatalf("run-7: %+v", seven)
	}
	if one, _ := st.ListRuns(ctx, 1); len(one) != 1 {
		t.Fatalf("ListRuns (one): %+v", one)
	}
	// Every row since the trail opened is the trail's, so its last three are
	// the last three of the table (ids from a sequence may skip).
	all, err := st.ListChain(ctx, 0)
	if err != nil || len(all) < 3 {
		t.Fatalf("ListChain: %d rows %v", len(all), err)
	}
	if rows, top, err := st.AuditBacklog(ctx, all[len(all)-3].ID, 10); err != nil || rows != 2 || top != all[len(all)-1].ID {
		t.Fatalf("AuditBacklog: %d %d %v", rows, top, err)
	}
	if rows, _, err := st.AuditBacklog(ctx, 0, 3); err != nil || rows != 3 {
		t.Fatalf("AuditBacklog (capped): %d %v", rows, err)
	}

	// A window of the trail, after an id, oldest first.
	between, err := st.ListChainBetween(ctx, start, time.Now().Add(time.Minute), all[len(all)-8].ID, 0)
	if err != nil || len(between) != 7 || between[0].Action != store.RunActionPending || between[4].Actor != "other" {
		t.Fatalf("ListChainBetween: %+v %v", between, err)
	}
	if one, _ := st.ListChainBetween(ctx, start, time.Now().Add(time.Minute), 0, 1); len(one) != 1 {
		t.Fatalf("ListChainBetween (one): %+v", one)
	}
	if none, _ := st.ListChainBetween(ctx, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour), 0, 0); len(none) != 0 {
		t.Fatalf("ListChainBetween (a later window): %+v", none)
	}

	// Ids lifted above a mark: the next row is past it, and a lower mark does
	// not take them back.
	top := all[len(all)-1].ID
	if err := st.ReserveAuditIDs(ctx, top+1000); err != nil {
		t.Fatalf("ReserveAuditIDs: %v", err)
	}
	lifted := &store.AuditEvent{Actor: "system", Action: "after.reserve"}
	if err := st.AppendAudit(ctx, lifted); err != nil || lifted.ID <= top+1000 {
		t.Fatalf("a row after ReserveAuditIDs: id %d (want > %d) %v", lifted.ID, top+1000, err)
	}
	if err := st.ReserveAuditIDs(ctx, 1); err != nil {
		t.Fatal(err)
	}
	again := &store.AuditEvent{Actor: "system", Action: "after.reserve.lower"}
	if err := st.AppendAudit(ctx, again); err != nil || again.ID <= lifted.ID {
		t.Fatalf("a lower mark took the ids back: %d after %d %v", again.ID, lifted.ID, err)
	}
}
