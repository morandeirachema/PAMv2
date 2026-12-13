package storetest

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/store"
)

// sessionIndexContract (PAMv2's Phase 17): the trail's rows build one index of
// people's sessions and agents' runs, which both stores search the same way.
func sessionIndexContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	stamp := time.Now().Format("150405.000000")
	person, agent := "idx-person-"+stamp, "idx-agent-"+stamp
	put := func(actor, action, detail, session string) {
		t.Helper()
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: actor, Action: action, Detail: detail, SessionID: session}); err != nil {
			t.Fatalf("AppendAudit(%s): %v", action, err)
		}
	}
	put(person, "session.start", "target:idx-web host:\"h\":22 cred_user:root mode:interactive session:abc", "")
	put(person, "session.record", "target:idx-web cred_user:root file:x.cast sha256:00", "")
	put(person, "session.end", "target:idx-web", "")
	put(person, "db.session.start", "target:idx-db db:app cred_user:app via:mssql", "")
	put(person, "db.session.denied", "target:idx-vault reason:no-grant", "")
	// An agent's run: two calls ran, one was refused; the chain's twin of a
	// call (no status) and the intent before it (requested) count for nothing.
	put(agent, "broker.tool_call.requested", "call:c1 tool:\"ssh_exec\" args_sha256:aa", "run-"+stamp)
	put(agent, "broker.tool_call.executed", "tool:\"ssh_exec\" call:c1 status:executed owner:\"dana\" session:\"run-"+stamp+"\"", "run-"+stamp)
	put(agent, "broker.tool_call.executed", "call:c1 tool:\"ssh_exec\" args_sha256:aa", "")
	put(agent, "broker.tool_call.executed", "tool:\"k8s_get\" call:c2 status:executed session:\"run-"+stamp+"\"", "run-"+stamp)
	put(agent, "broker.tool_call.denied", "tool:\"ssh_exec\" call:c3 status:denied session:\"run-"+stamp+"\"", "run-"+stamp)

	search := func(q store.SessionQuery) []store.SessionRecord {
		t.Helper()
		got, err := st.SearchSessions(ctx, q)
		if err != nil {
			t.Fatalf("SearchSessions(%+v): %v", q, err)
		}
		return got
	}
	mine := search(store.SessionQuery{Actor: person})
	if len(mine) != 3 {
		t.Fatalf("the person's sessions: %+v", mine)
	}
	// Newest first: the refusal, the open database session, the ended SSH one.
	if r := mine[0]; r.Outcome != store.OutcomeRefused || r.Target != "idx-vault" || r.Protocol != "postgres" || r.EndedAt == nil {
		t.Fatalf("the refusal: %+v", r)
	}
	if r := mine[1]; r.Outcome != store.OutcomeOpen || r.Protocol != "mssql" || r.EndedAt != nil {
		t.Fatalf("the open session: %+v", r)
	}
	if r := mine[2]; r.Outcome != store.OutcomeEnded || r.Protocol != "ssh" || !r.Recorded || r.EndedAt == nil || r.Kind != store.SessionKindPerson {
		t.Fatalf("the ended, recorded session: %+v", r)
	}
	runs := search(store.SessionQuery{Actor: agent})
	if len(runs) != 1 || runs[0].Kind != store.SessionKindAgent || runs[0].Run != "run-"+stamp || runs[0].Calls != 3 ||
		runs[0].Outcome != store.OutcomeDenied || runs[0].Protocol != "mcp" {
		t.Fatalf("the agent's run: %+v", runs)
	}
	yes := true
	for name, c := range map[string]struct {
		q    store.SessionQuery
		want int
	}{
		"by target, any capitals":    {store.SessionQuery{Target: "IDX-WEB"}, 1},
		"recorded only":              {store.SessionQuery{Actor: person, Recorded: &yes}, 1},
		"refused only":               {store.SessionQuery{Actor: person, Outcome: store.OutcomeRefused}, 1},
		"by protocol":                {store.SessionQuery{Actor: person, Protocol: "mssql"}, 1},
		"runs only":                  {store.SessionQuery{Kind: store.SessionKindAgent, Actor: agent}, 1},
		"a window before everything": {store.SessionQuery{Actor: person, To: time.Now().Add(-time.Hour)}, 0},
		"a window around now":        {store.SessionQuery{Actor: person, From: time.Now().Add(-time.Hour), To: time.Now().Add(time.Hour)}, 3},
		"one page":                   {store.SessionQuery{Actor: person, Limit: 2}, 2},
		"the page after":             {store.SessionQuery{Actor: person, Before: mine[1].ID}, 1},
	} {
		if got := search(c.q); len(got) != c.want {
			t.Fatalf("%s: %d records, want %d: %+v", name, len(got), c.want, got)
		}
	}
}

// auditQueryContract (PAMv2's Phase 17): the audit list filters and pages the
// same way in both stores.
func auditQueryContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	who := "aq-" + time.Now().Format("150405.000000")
	for _, a := range []string{"target.create", "target.update", "grant.create", "target.delete"} {
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: who, Action: a, Detail: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	q := func(aq store.AuditQuery) []store.AuditEvent {
		t.Helper()
		got, err := st.QueryAudit(ctx, aq)
		if err != nil {
			t.Fatalf("QueryAudit(%+v): %v", aq, err)
		}
		return got
	}
	all := q(store.AuditQuery{Actor: strings.ToUpper(who)})
	if len(all) != 4 || all[0].Action != "target.delete" {
		t.Fatalf("by actor, newest first: %+v", all)
	}
	if got := q(store.AuditQuery{Actor: who, Action: "target.*"}); len(got) != 3 {
		t.Fatalf("an action prefix: %+v", got)
	}
	if got := q(store.AuditQuery{Actor: who, Action: "grant.create"}); len(got) != 1 {
		t.Fatalf("an exact action: %+v", got)
	}
	if got := q(store.AuditQuery{Actor: who, Limit: 2}); len(got) != 2 {
		t.Fatalf("a page: %+v", got)
	}
	if got := q(store.AuditQuery{Actor: who, BeforeID: all[1].ID}); len(got) != 2 || got[0].ID != all[2].ID {
		t.Fatalf("the page after: %+v", got)
	}
	if got := q(store.AuditQuery{Actor: who, Until: time.Now().Add(-time.Hour)}); len(got) != 0 {
		t.Fatalf("a window before: %+v", got)
	}
}

// trailCutContract (PAMv2's Phase 17): a cut deletes the trail's rows through
// an id and keeps the anchor, and the chain then verifies from it once a
// verified row names it, in both stores.
func trailCutContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	if _, _, ok, err := st.ChainAnchor(ctx); err != nil || ok {
		t.Fatalf("ChainAnchor before any cut: %v %v", ok, err)
	}
	chain, err := auditchain.New(make([]byte, auditchain.KeySize), ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), st)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := chain.Append(ctx, auditchain.Event{Actor: "cut", Action: "target.create", Detail: "x"}); err != nil {
			t.Fatalf("chain append: %v", err)
		}
	}
	last, err := st.LastChainBefore(ctx, time.Now().Add(time.Hour))
	if err != nil || last == nil {
		t.Fatalf("LastChainBefore: %+v %v", last, err)
	}
	if none, err := st.LastChainBefore(ctx, time.Now().Add(-24*time.Hour)); err != nil || none != nil {
		t.Fatalf("LastChainBefore a day ago: %+v %v", none, err)
	}
	if _, err := chain.Append(ctx, auditchain.Event{Actor: "system-retention", Action: auditchain.ActionTrailCut, Detail: auditchain.CutDetail(last.ID, last.HMAC, "")}); err != nil {
		t.Fatal(err)
	}
	n, err := st.CutTrail(ctx, last.ID, last.HMAC)
	if err != nil || n < 3 {
		t.Fatalf("CutTrail: %d %v", n, err)
	}
	if through, head, ok, err := st.ChainAnchor(ctx); err != nil || !ok || through != last.ID || string(head) != string(last.HMAC) {
		t.Fatalf("ChainAnchor after the cut: %d %v %v", through, ok, err)
	}
	if res, err := chain.Verify(ctx, 0); err != nil || !res.OK || res.Count != 1 {
		t.Fatalf("verified from the anchor: %+v %v", res, err)
	}
}
