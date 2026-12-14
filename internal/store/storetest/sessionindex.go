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
	// The gateway's refusals of a target (fixed in v0.3.1): session.denied
	// names the target and its protocol (ssh before it did); access.denied
	// is a refused connection only with a protocol; a refusal with no
	// target, or of an agent's call, is no session.
	gate := "idx-gate-" + stamp
	put(gate, "session.denied", "target:idx-plc protocol:tcp reason:no-grant", "")
	put(gate, "session.denied", "target:idx-old reason:target-policy", "")
	put(gate, "session.denied", "login:root@idx-web reason:source-ip-not-allowed", "")
	put(gate, "session.denied", "target:idx-web protocol:ssh reason:justification-required via:agent-broker", "")
	put(gate, "access.denied", "target:idx-web reason:approval-required", "")
	put(gate, "access.denied", "target:idx-win protocol:winrm reason:protocol-not-allowed", "")
	refused := search(store.SessionQuery{Actor: gate})
	got := []string{}
	for _, r := range refused {
		if r.Outcome != store.OutcomeRefused || r.Kind != store.SessionKindPerson {
			t.Fatalf("a gateway refusal: %+v", r)
		}
		got = append(got, r.Target+"/"+r.Protocol)
	}
	if strings.Join(got, ",") != "idx-win/winrm,idx-old/ssh,idx-plc/tcp" {
		t.Fatalf("the gateway's refusals: %v", got)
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

// sharedAccountContract (PAMv2's Phase 18): an account vaulted once and
// attached to two targets is read, written and rotated through either, once
// for both; it is not deleted while a target holds it.
func sharedAccountContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	stamp := time.Now().Format("150405.000000")
	var targets []int64
	for _, n := range []string{"sa-a-", "sa-b-"} {
		tg := &store.Target{Name: n + stamp, Host: "10.0.0.9", Port: 22, OSType: "linux", Protocol: "ssh"}
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		targets = append(targets, tg.ID)
	}
	if err := st.CreateSharedAccount(ctx, &store.SharedAccount{Name: "no-home-" + stamp, Username: "x", HomeTargetID: ptr(int64(1 << 40))}); err != store.ErrNotFound {
		t.Fatalf("a home that is no target: %v", err)
	}
	a := &store.SharedAccount{Name: "corp-svc-" + stamp, Username: "CORP\\svc", HomeTargetID: ptr(targets[0])}
	if err := st.CreateSharedAccount(ctx, a); err != nil || a.ID == 0 || a.SecretType != store.SecretTypePassword {
		t.Fatalf("CreateSharedAccount: %+v %v", a, err)
	}
	if err := st.CreateSharedAccount(ctx, &store.SharedAccount{Name: a.Name, Username: "x"}); err != store.ErrConflict {
		t.Fatalf("a name taken: %v", err)
	}
	if err := st.SetSharedAccountSecret(ctx, a.ID, "v2:first"); err != nil {
		t.Fatal(err)
	}
	var creds []*store.Credential
	for _, tid := range targets {
		c, err := st.AttachSharedAccount(ctx, a.ID, tid)
		if err != nil || c.SharedAccountID == nil || *c.SharedAccountID != a.ID || c.Username != a.Username || c.SecretEnc != "v2:first" {
			t.Fatalf("AttachSharedAccount: %+v %v", c, err)
		}
		creds = append(creds, c)
	}
	if _, err := st.AttachSharedAccount(ctx, a.ID, targets[0]); err != store.ErrConflict {
		t.Fatalf("attached twice: %v", err)
	}
	if _, err := st.AttachSharedAccount(ctx, a.ID, 1<<40); err != store.ErrNotFound {
		t.Fatalf("attached to no target: %v", err)
	}
	// A write through one attachment is the account's: the other reads it.
	if err := st.UpdateCredentialSecretEnc(ctx, creds[0].ID, "v2:second"); err != nil {
		t.Fatal(err)
	}
	if got, err := st.GetCredential(ctx, creds[1].ID); err != nil || got.SecretEnc != "v2:second" || got.SharedAccountID == nil {
		t.Fatalf("the other attachment after a write: %+v %v", got, err)
	}
	if err := st.RotateCredentialSecret(ctx, creds[1].ID, "v2:third", time.Now()); err != nil {
		t.Fatal(err)
	}
	if list, err := st.ListCredentials(ctx, targets[0], 0, 0); err != nil || len(list) != 1 || list[0].SecretEnc != "v2:third" {
		t.Fatalf("the first attachment after a rotation through the second: %+v %v", list, err)
	}
	// A credential of its own on a third target is adopted: same row, the
	// account's secret, its own envelope gone.
	third := &store.Target{Name: "sa-c-" + stamp, Host: "10.0.0.9", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, third); err != nil {
		t.Fatal(err)
	}
	targets = append(targets, third.ID)
	own := &store.Credential{TargetID: third.ID, Username: "CORP\\svc", SecretType: store.SecretTypePassword, SecretEnc: "v2:own"}
	if err := st.CreateCredential(ctx, own); err != nil {
		t.Fatal(err)
	}
	if err := st.AdoptCredential(ctx, a.ID, own.ID); err != nil {
		t.Fatalf("AdoptCredential: %v", err)
	}
	if err := st.AdoptCredential(ctx, a.ID, own.ID); err != store.ErrConflict {
		t.Fatalf("adopted twice: %v", err)
	}
	if err := st.AdoptCredential(ctx, a.ID, 1<<40); err != store.ErrNotFound {
		t.Fatalf("adopted no credential: %v", err)
	}
	if c, err := st.GetCredential(ctx, own.ID); err != nil || c.SecretEnc != "v2:third" || c.SharedAccountID == nil {
		t.Fatalf("the adopted credential: %+v %v", c, err)
	}
	creds = append(creds, own)
	got, err := st.GetSharedAccount(ctx, a.ID)
	if err != nil || got.SecretEnc != "v2:third" || got.RotatedAt == nil || got.Attached != 3 || got.HomeTargetID == nil || *got.HomeTargetID != targets[0] {
		t.Fatalf("GetSharedAccount: %+v %v", got, err)
	}
	if all, err := st.ListSharedAccounts(ctx); err != nil || len(all) == 0 || all[len(all)-1].SecretEnc != "" || all[len(all)-1].Attached != 3 {
		t.Fatalf("ListSharedAccounts: %+v %v", all, err)
	}
	if err := st.DeleteSharedAccount(ctx, a.ID); err != store.ErrConflict {
		t.Fatalf("deleted while attached: %v", err)
	}
	for _, c := range creds {
		if err := st.DeleteCredential(ctx, c.ID); err != nil {
			t.Fatal(err)
		}
	}
	// Its home deleted, the account has none (and is not rotated by PAMv2).
	if err := st.DeleteTarget(ctx, targets[0]); err != nil {
		t.Fatal(err)
	}
	targets = targets[1:]
	if got, err := st.GetSharedAccount(ctx, a.ID); err != nil || got.HomeTargetID != nil {
		t.Fatalf("an account whose home was deleted: %+v %v", got, err)
	}
	if err := st.DeleteSharedAccount(ctx, a.ID); err != nil {
		t.Fatalf("DeleteSharedAccount: %v", err)
	}
	if _, err := st.GetSharedAccount(ctx, a.ID); err != store.ErrNotFound {
		t.Fatalf("after delete: %v", err)
	}
	for _, tid := range targets {
		if err := st.DeleteTarget(ctx, tid); err != nil {
			t.Fatal(err)
		}
	}
}

func ptr[T any](v T) *T { return &v }
