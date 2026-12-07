package pgstore_test

import (
	"context"
	"crypto/ed25519"
	"strconv"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/agents/store/trail"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestTheTrailJoinsOnPostgres is PAMv2's Phase 6, step 3b in one database:
// the agent broker's trail joins the server's one trail once, the server's
// audit ids lifted above the agent broker's own (here there are more of
// them), its rows after the join the trail's, and a cursor walks from its own
// rows into the trail without a repeat or a gap. Both chains verify.
func TestTheTrailJoinsOnPostgres(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)
	server, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	broker, err := pgstore.OpenIn(ctx, dsn, "broker")
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()

	key := make([]byte, auditchain.KeySize)
	for i := range key {
		key[i] = byte(i + 11)
	}
	sk := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	ownChain, err := auditchain.New(key, sk, broker)
	if err != nil {
		t.Fatal(err)
	}
	const ownRows = 30
	for i := 0; i < ownRows; i++ {
		if err := broker.AppendAudit(ctx, &store.AuditEvent{Actor: "admin", Action: "grant.create", Detail: "n:" + strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 3; i++ {
		if _, err := ownChain.Append(ctx, auditchain.Event{Actor: "bot", Action: store.ActionToolCallExecuted, SessionID: "run-1"}); err != nil {
			t.Fatal(err)
		}
	}
	tr, err := auditchain.New(key, sk, server)
	if err != nil {
		t.Fatal(err)
	}
	if err := serverstore.OpenTrail(ctx, server, tr); err != nil {
		t.Fatal(err)
	}
	if err := server.AppendAudit(ctx, &serverstore.AuditEvent{Actor: "ops", Action: "target.create"}); err != nil {
		t.Fatal(err)
	}

	j, wrote, err := trail.Open(ctx, broker, server, tr)
	if err != nil || !wrote || j.AuditBefore != ownRows || j.ChainBefore == 0 || j.ID <= ownRows {
		t.Fatalf("the join: %+v %v %v", j, wrote, err)
	}
	if again, wrote, err := trail.Open(ctx, broker, server, tr); err != nil || wrote || again.ID != j.ID {
		t.Fatalf("a second Open: %+v %v %v", again, wrote, err)
	}
	st := trail.Over(broker, server, j)
	ev := &store.AuditEvent{Actor: "admin", Action: "agent.create"}
	if err := st.AppendAudit(ctx, ev); err != nil || ev.ID <= j.ID {
		t.Fatalf("a row after the join: %+v %v", ev, err)
	}
	if _, err := tr.Append(ctx, auditchain.Event{Actor: "bot", Action: store.ActionToolCallExecuted, SessionID: "run-1"}); err != nil {
		t.Fatal(err)
	}

	var cursor int64
	walked := 0
	for page := 0; page < 20; page++ {
		rows, err := st.ListAuditAfter(ctx, cursor, 7)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			if r.ID <= cursor {
				t.Fatalf("the walk went back: %d after %d", r.ID, cursor)
			}
			cursor = r.ID
			walked++
		}
	}
	// Own's 30, then the trail from the join: the joining row, the agent
	// broker's row and the chain row after it.
	if walked != ownRows+3 {
		t.Fatalf("walked %d rows, want %d", walked, ownRows+3)
	}
	run, err := st.ListChainBySession(ctx, "run-1")
	if err != nil || len(run) != 4 {
		t.Fatalf("a run across the join: %d %v", len(run), err)
	}
	for name, c := range map[string]*auditchain.Chain{"the one trail": tr, "the agent broker's chain before it": ownChain} {
		if res, err := c.Verify(ctx, 0); err != nil || !res.OK {
			t.Fatalf("%s does not verify: %+v %v", name, res, err)
		}
	}
}
