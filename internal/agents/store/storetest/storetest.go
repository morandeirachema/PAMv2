// Package storetest is the store conformance suite: one set of behavioural
// tests every store.Store implementation must pass. It is the only thing
// holding memstore and pgstore to identical semantics — when it misses a case
// the two can silently diverge, so every Store method is exercised here.
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// Run executes the suite against a fresh, empty store produced by open.
func Run(t *testing.T, open func(t *testing.T) store.Store) {
	t.Helper()
	cases := []struct {
		name string
		fn   func(t *testing.T, st store.Store)
	}{
		{"targets", testTargets}, {"credentials", testCredentials}, {"agentKeys", testAgentKeys},
		{"grants", testGrants}, {"users", testUsers}, {"audit", testAudit}, {"chain", testChain},
		{"resumeTokens", testResumeTokens}, {"pins", testPins}, {"keyMaterial", testKeyMaterial},
		{"parkedCalls", testParkedCalls}, {"callOutcomes", testCallOutcomes}, {"callArgs", testCallArgs},
		{"agentRegistry", testAgentRegistry}, {"credentialOAuth", testCredentialOAuth}, {"settings", testSettings}, {"grantLifecycle", testGrantLifecycle}, {"auditCount", testAuditCount}, {"reviews", testReviews}, {"agentBinding", testAgentBinding}, {"rewrap", testRewrap}, {"delegations", testDelegations}, {"callResults", testCallResults},
		{"httpTarget", testHTTPTarget},
		{"credentialSSHCA", testCredentialSSHCA},
		{"credentialTemplate", testCredentialTemplate},
		{"credentialKinds", testCredentialKinds},
		{"credentialRotation", testCredentialRotation},
		{"approvalLinks", testApprovalLinks},
		{"auditStream", testAuditStream},
		{"k8sTarget", testK8sTarget},
		{"targetDisabled", testTargetDisabled},
		{"sessionUser", testSessionUser},
		{"actors", testActors},
		{"oauthLogin", testOAuthLogin},
		{"userSubject", testUserSubject},
		{"loginIssuer", testLoginIssuer},
		{"subjectProof", testSubjectProof},
		{"signInState", testSignInState},
		{"modernRun", testModernRun},
		{"oauthClient", testOAuthClient},
		{"runStop", testRunStop},
		{"signals", testSignals},
		{"plans", testPlans},
		{"activity", testActivity},
		{"usage", testUsage},
		{"pendingDrops", testPendingDrops},
		{"across", testAcross},
		{"proofs", testProofs},
		{"backchannel", testBackchannel},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { c.fn(t, open(t)) })
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
}

func mkTarget(t *testing.T, st store.Store, name string) *store.Target {
	t.Helper()
	tg := &store.Target{Name: name, Kind: store.TargetKindSSH, Host: "h", Port: 22}
	must(t, st.CreateTarget(context.Background(), tg))
	return tg
}

func testTargets(t *testing.T, st store.Store) {
	ctx := context.Background()
	a := mkTarget(t, st, "alpha")
	if a.ID == 0 || a.CreatedAt.IsZero() {
		t.Fatal("id/created_at not assigned")
	}
	wantErr(t, st.CreateTarget(ctx, &store.Target{Name: "Alpha", Kind: "ssh", Host: "h", Port: 22}), store.ErrConflict)
	m := &store.Target{Name: "mcp-1", Kind: store.TargetKindMCP, URL: "https://up/mcp"}
	must(t, st.CreateTarget(ctx, m))
	got, err := st.GetTarget(ctx, m.ID)
	must(t, err)
	if got.URL != "https://up/mcp" || got.Kind != store.TargetKindMCP {
		t.Fatalf("%+v", got)
	}
	pg := &store.Target{Name: "pg-1", Kind: store.TargetKindPostgres, Host: "db", Port: 5432, Database: "billing"}
	must(t, st.CreateTarget(ctx, pg))
	if got, _ := st.GetTarget(ctx, pg.ID); got.Database != "billing" {
		t.Fatalf("%+v", got)
	}
	must(t, st.DeleteTarget(ctx, pg.ID))
	if _, err := st.GetTargetByName(ctx, "alpha"); err != nil {
		t.Fatal(err)
	}
	_, err = st.GetTargetByName(ctx, "nope")
	wantErr(t, err, store.ErrNotFound)
	list, err := st.ListTargets(ctx)
	must(t, err)
	if len(list) != 2 || list[0].ID != a.ID {
		t.Fatalf("list %+v", list)
	}
	must(t, st.DeleteTarget(ctx, a.ID))
	wantErr(t, st.DeleteTarget(ctx, a.ID), store.ErrNotFound)
	_, err = st.GetTarget(ctx, a.ID)
	wantErr(t, err, store.ErrNotFound)
}

func testCredentials(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := mkTarget(t, st, "t1")
	c := &store.Credential{TargetID: tg.ID, Username: "root", Kind: store.CredPassword}
	must(t, st.CreateCredential(ctx, c))
	wantErr(t, st.CreateCredential(ctx, &store.Credential{TargetID: 9999, Kind: "password"}), store.ErrNotFound)
	must(t, st.SetCredentialSecret(ctx, c.ID, "v1:abc"))
	wantErr(t, st.SetCredentialSecret(ctx, 9999, "x"), store.ErrNotFound)
	got, err := st.GetCredential(ctx, c.ID)
	must(t, err)
	if got.SecretEnc != "v1:abc" || got.Username != "root" {
		t.Fatalf("%+v", got)
	}
	// Reserved id, inserted sealed in one write; reusing the id conflicts.
	rid, err := st.ReserveCredentialID(ctx)
	must(t, err)
	if rid <= c.ID {
		t.Fatalf("reserved id %d not after %d", rid, c.ID)
	}
	h := &store.Credential{ID: rid, TargetID: tg.ID, Kind: store.CredHeader, HeaderName: "X-Api-Key", SecretEnc: "v1:sealed-at-insert"}
	must(t, st.CreateCredential(ctx, h))
	wantErr(t, st.CreateCredential(ctx, &store.Credential{ID: rid, TargetID: tg.ID, Kind: store.CredHeader}), store.ErrConflict)
	if got, _ := st.GetCredential(ctx, rid); got.SecretEnc != "v1:sealed-at-insert" {
		t.Fatalf("%+v", got)
	}
	list, err := st.ListCredentials(ctx, tg.ID)
	must(t, err)
	if len(list) != 2 || list[0].SecretEnc != "v1:abc" || list[1].HeaderName != "X-Api-Key" {
		t.Fatalf("%+v", list)
	}
	all, _ := st.ListCredentials(ctx, 0)
	if len(all) != 2 {
		t.Fatal("list all")
	}
	must(t, st.DeleteCredential(ctx, h.ID))
	wantErr(t, st.DeleteCredential(ctx, h.ID), store.ErrNotFound)
	// Cascade on target delete.
	must(t, st.DeleteTarget(ctx, tg.ID))
	_, err = st.GetCredential(ctx, c.ID)
	wantErr(t, err, store.ErrNotFound)
}

func testAgentKeys(t *testing.T, st store.Store) {
	ctx := context.Background()
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	k := &store.AgentKey{Name: "bot", Owner: "alice", TokenHash: "h1", ExpiresAt: &exp}
	must(t, st.CreateAgentKey(ctx, k))
	wantErr(t, st.CreateAgentKey(ctx, &store.AgentKey{Name: "BOT", Owner: "a", TokenHash: "h2"}), store.ErrConflict)
	got, err := st.GetAgentKeyByTokenHash(ctx, "h1")
	must(t, err)
	if got.Name != "bot" || got.ExpiresAt == nil || !got.ExpiresAt.Equal(exp) || got.LastUsedAt != nil {
		t.Fatalf("%+v", got)
	}
	// Mutating the returned row must not touch the stored one.
	*got.ExpiresAt = time.Time{}
	again, _ := st.GetAgentKey(ctx, k.ID)
	if again.ExpiresAt.IsZero() {
		t.Fatal("stored row mutated through the returned pointer")
	}
	if _, err := st.GetAgentKeyByName(ctx, "bot"); err != nil {
		t.Fatal(err)
	}
	_, err = st.GetAgentKeyByTokenHash(ctx, "nope")
	wantErr(t, err, store.ErrNotFound)
	must(t, st.SetAgentKeyDisabled(ctx, k.ID, true))
	// Disabled keys are still returned by hash; the verifier decides.
	got, _ = st.GetAgentKeyByTokenHash(ctx, "h1")
	if !got.Disabled {
		t.Fatal("disabled not persisted")
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	must(t, st.TouchAgentKey(ctx, k.ID, at))
	got, _ = st.GetAgentKey(ctx, k.ID)
	if got.LastUsedAt == nil || !got.LastUsedAt.Equal(at) {
		t.Fatalf("touch: %+v", got.LastUsedAt)
	}
	wantErr(t, st.TouchAgentKey(ctx, 9999, at), store.ErrNotFound)
	list, _ := st.ListAgentKeys(ctx)
	if len(list) != 1 {
		t.Fatal("list")
	}
	// Rotation replaces the hash only.
	must(t, st.SetAgentKeyToken(ctx, k.ID, "h-new"))
	if _, err := st.GetAgentKeyByTokenHash(ctx, "h1"); err == nil {
		t.Fatal("old hash still authenticates")
	}
	if rot, err := st.GetAgentKeyByTokenHash(ctx, "h-new"); err != nil || rot.Owner != "alice" || !rot.Disabled {
		t.Fatalf("rotated key lost its row state: %+v %v", rot, err)
	}
	wantErr(t, st.SetAgentKeyToken(ctx, 9999, "x"), store.ErrNotFound)
	// A key's expiry is replaced, and cleared (PAMv2's Phase 11).
	until := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	must(t, st.SetAgentKeyExpiry(ctx, k.ID, &until))
	if got, err := st.GetAgentKey(ctx, k.ID); err != nil || got.ExpiresAt == nil || !got.ExpiresAt.Equal(until) || got.TokenHash != "h-new" {
		t.Fatalf("expiry set: %+v %v", got, err)
	}
	must(t, st.SetAgentKeyExpiry(ctx, k.ID, nil))
	if got, _ := st.GetAgentKey(ctx, k.ID); got.ExpiresAt != nil {
		t.Fatalf("expiry cleared: %v", got.ExpiresAt)
	}
	wantErr(t, st.SetAgentKeyExpiry(ctx, 9999, nil), store.ErrNotFound)
	must(t, st.DeleteAgentKey(ctx, k.ID))
	wantErr(t, st.DeleteAgentKey(ctx, k.ID), store.ErrNotFound)
}

func testGrants(t *testing.T, st store.Store) {
	ctx := context.Background()
	t1, t2 := mkTarget(t, st, "g1"), mkTarget(t, st, "g2")
	must(t, st.CreateAgentKey(ctx, &store.AgentKey{Name: "bot", Owner: "a", TokenHash: "h"}))
	g := &store.TargetGrant{TargetID: t1.ID, Agent: "bot"}
	must(t, st.CreateGrant(ctx, g))
	wantErr(t, st.CreateGrant(ctx, &store.TargetGrant{TargetID: t1.ID, Agent: "bot"}), store.ErrConflict)
	wantErr(t, st.CreateGrant(ctx, &store.TargetGrant{TargetID: 9999, Agent: "bot"}), store.ErrNotFound)
	must(t, st.CreateGrant(ctx, &store.TargetGrant{TargetID: t2.ID, Agent: "bot"}))
	must(t, st.CreateGrant(ctx, &store.TargetGrant{TargetID: t2.ID, Agent: "other"}))
	one, _ := st.ListGrants(ctx, t1.ID)
	all, _ := st.ListGrants(ctx, 0)
	if len(one) != 1 || len(all) != 3 || all[0].ID != g.ID {
		t.Fatalf("%d %d", len(one), len(all))
	}
	must(t, st.DeleteGrant(ctx, g.ID))
	wantErr(t, st.DeleteGrant(ctx, g.ID), store.ErrNotFound)
	// Deleting an agent key drops its grants; deleting a target drops its grants.
	k, _ := st.GetAgentKeyByName(ctx, "bot")
	must(t, st.DeleteAgentKey(ctx, k.ID))
	all, _ = st.ListGrants(ctx, 0)
	if len(all) != 1 || all[0].Agent != "other" {
		t.Fatalf("agent cascade: %+v", all)
	}
	must(t, st.DeleteTarget(ctx, t2.ID))
	all, _ = st.ListGrants(ctx, 0)
	if len(all) != 0 {
		t.Fatal("target cascade")
	}
}

func testUsers(t *testing.T, st store.Store) {
	ctx := context.Background()
	u := &store.User{Username: "alice", Role: "approver", Groups: []string{"sre"}, TokenHash: "t1"}
	must(t, st.CreateUser(ctx, u))
	wantErr(t, st.CreateUser(ctx, &store.User{Username: "Alice", Role: "auditor", TokenHash: "t2"}), store.ErrConflict)
	must(t, st.CreateUser(ctx, &store.User{Username: "bob", Role: "auditor", TokenHash: "t3"}))
	got, err := st.GetUserByTokenHash(ctx, "t1")
	must(t, err)
	if got.Username != "alice" || len(got.Groups) != 1 || got.Groups[0] != "sre" {
		t.Fatalf("%+v", got)
	}
	got.Groups[0] = "mutated"
	again, _ := st.GetUserByName(ctx, "ALICE")
	if again.Groups[0] != "sre" {
		t.Fatal("groups mutated through the returned slice")
	}
	bob, _ := st.GetUserByName(ctx, "bob")
	if len(bob.Groups) != 0 {
		t.Fatalf("empty groups: %v", bob.Groups)
	}
	_, err = st.GetUserByTokenHash(ctx, "nope")
	wantErr(t, err, store.ErrNotFound)
	list, _ := st.ListUsers(ctx)
	if len(list) != 2 {
		t.Fatal("list")
	}
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	must(t, st.SetUserToken(ctx, u.ID, "t-new", &exp))
	if _, err := st.GetUserByTokenHash(ctx, "t1"); err == nil {
		t.Fatal("old user token still resolves")
	}
	if rot, err := st.GetUserByTokenHash(ctx, "t-new"); err != nil || rot.Username != "alice" || rot.Groups[0] != "sre" || rot.TokenExpiresAt == nil || !rot.TokenExpiresAt.Equal(exp) {
		t.Fatalf("%+v %v", rot, err)
	}
	must(t, st.SetUserToken(ctx, u.ID, "t-new2", nil))
	if rot, err := st.GetUserByTokenHash(ctx, "t-new2"); err != nil || rot.TokenExpiresAt != nil {
		t.Fatalf("a rotation with no expiry kept one: %+v %v", rot, err)
	}
	wantErr(t, st.SetUserToken(ctx, 9999, "x", nil), store.ErrNotFound)
	// A row's groups change after it is made (PAMv2's Phase 23): the change
	// is given the row as it is, and changes made at once all hold.
	before, after, err := st.UpdateUserGroups(ctx, u.ID, func(cur []string) []string {
		if len(cur) != 1 || cur[0] != "sre" {
			t.Errorf("the change was given %v", cur)
		}
		return append(cur, "dba")
	})
	if err != nil || len(before) != 1 || len(after) != 2 || after[1] != "dba" {
		t.Fatalf("UpdateUserGroups: %v -> %v, %v", before, after, err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, _, err := st.UpdateUserGroups(ctx, u.ID, func(cur []string) []string { return append(cur, fmt.Sprintf("team-%02d", i)) }); err != nil {
				t.Errorf("a change made beside others: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if got, err := st.GetUserByName(ctx, "alice"); err != nil || len(got.Groups) != 14 {
		t.Fatalf("twelve changes at once left %d groups: %v %v", len(got.Groups), got.Groups, err)
	}
	if _, after, err := st.UpdateUserGroups(ctx, u.ID, func([]string) []string { return nil }); err != nil || len(after) != 0 {
		t.Fatalf("to no groups: %v %v", after, err)
	}
	if got, err := st.GetUserByName(ctx, "alice"); err != nil || len(got.Groups) != 0 {
		t.Fatalf("after clearing: %+v %v", got, err)
	}
	_, _, err = st.UpdateUserGroups(ctx, 9999, func(c []string) []string { return c })
	wantErr(t, err, store.ErrNotFound)
	// Ending the sessions of someone who has none ends none, and is no error.
	if n, err := st.EndSessions(ctx, "nobody-at-all"); err != nil || n != 0 {
		t.Fatalf("EndSessions: %d %v", n, err)
	}
	must(t, st.DeleteUser(ctx, u.ID))
	wantErr(t, st.DeleteUser(ctx, u.ID), store.ErrNotFound)
}

func testAudit(t *testing.T, st store.Store) {
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		must(t, st.AppendAudit(ctx, &store.AuditEvent{Actor: "admin", Action: "x", Detail: "n"}))
	}
	ev := &store.AuditEvent{Actor: "admin", Action: "last", Detail: "d"}
	must(t, st.AppendAudit(ctx, ev))
	if ev.ID == 0 || ev.TS.IsZero() {
		t.Fatal("id/ts not assigned")
	}
	newest, err := st.ListAudit(ctx, 2)
	must(t, err)
	if len(newest) != 2 || newest[0].Action != "last" {
		t.Fatalf("%+v", newest)
	}
	all, _ := st.ListAudit(ctx, 0)
	if len(all) != 6 {
		t.Fatal("default page")
	}

	// FindAudit (PAMv2's Phase 36): one action's rows, newest first, by
	// actor, by time and by what the detail holds; no fragment is a pattern.
	for _, d := range []string{"agent:bot id:7 from:alice to:bob", "agent:bot-2 id:8 from:alice to:bob", "agent:bot id:7 from:bob to:carol"} {
		must(t, st.AppendAudit(ctx, &store.AuditEvent{Actor: "admin", Action: "agent.owner_changed", Detail: d}))
	}
	must(t, st.AppendAudit(ctx, &store.AuditEvent{Actor: "dana", Action: "agent.owner_changed", Detail: "agent:bot id:7 from:carol to:dana"}))
	epoch := time.Now().Add(-time.Hour)
	find := func(what string, q store.ChainQuery, want ...string) {
		t.Helper()
		if q.Action == "" {
			q.Action = "agent.owner_changed"
		}
		if q.Since.IsZero() {
			q.Since = epoch
		}
		rows, err := st.FindAudit(ctx, q)
		must(t, err)
		got := []string{}
		for _, r := range rows {
			if r.ID == 0 || r.TS.IsZero() || r.Actor == "" || r.Action != q.Action {
				t.Fatalf("%s: a row without its fields: %+v", what, r)
			}
			got = append(got, r.Detail[strings.LastIndex(r.Detail, "to:")+3:])
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("FindAudit, %s: %v, want %v", what, got, want)
		}
	}
	find("one agent's, newest first", store.ChainQuery{Contains: []string{"agent:bot ", "id:7 "}}, "dana", "carol", "bob")
	find("one actor's", store.ChainQuery{Actor: "dana"}, "dana")
	find("bounded", store.ChainQuery{Limit: 2}, "dana", "carol")
	find("nothing so recent", store.ChainQuery{Since: time.Now().Add(time.Hour)})
	find("before a moment", store.ChainQuery{Before: epoch})
	find("a fragment is not a pattern", store.ChainQuery{Contains: []string{"agent:bot%"}})
	find("another action", store.ChainQuery{Action: "agent.create"})
	find("a primary row has no run", store.ChainQuery{SessionID: "run-1"})
}

func testChain(t *testing.T, st store.Store) {
	ctx := context.Background()
	head, err := st.GetChainHead(ctx)
	must(t, err)
	if head != nil {
		t.Fatal("genesis head not nil")
	}
	var seenHeads []*store.ChainEvent
	for i := 0; i < 3; i++ {
		ev, err := st.AppendChainLinked(ctx, func(h *store.ChainEvent) store.ChainEvent {
			seenHeads = append(seenHeads, h)
			prev := []byte{}
			if h != nil {
				prev = h.HMAC
			}
			return store.ChainEvent{Actor: "bot", OnBehalfOf: "alice", Action: "a", Detail: "d", Scope: "s", PrevHash: prev, HMAC: []byte{byte(i + 1)}}
		})
		must(t, err)
		if ev.ID == 0 || ev.TS.IsZero() || ev.HMAC[0] != byte(i+1) {
			t.Fatalf("%+v", ev)
		}
	}
	if seenHeads[0] != nil || seenHeads[1] == nil || seenHeads[1].HMAC[0] != 1 || seenHeads[2].HMAC[0] != 2 {
		t.Fatal("link did not see the running head")
	}
	all, _ := st.ListChain(ctx, 0)
	two, _ := st.ListChain(ctx, 2)
	if len(all) != 3 || len(two) != 2 || all[0].HMAC[0] != 1 || len(all[0].PrevHash) != 0 || all[1].PrevHash[0] != 1 {
		t.Fatalf("%+v", all)
	}
	head, _ = st.GetChainHead(ctx)
	if head == nil || head.HMAC[0] != 3 || head.OnBehalfOf != "alice" || head.Scope != "s" {
		t.Fatalf("%+v", head)
	}
	// Cursor paging.
	page, err := st.ListChainAfter(ctx, all[0].ID, 1)
	must(t, err)
	if len(page) != 1 || page[0].ID != all[1].ID {
		t.Fatalf("after: %+v", page)
	}
	if rest, _ := st.ListChainAfter(ctx, all[2].ID, 0); len(rest) != 0 {
		t.Fatal("past the end must be empty")
	}
	must(t, st.Ping(ctx))
	n, err := st.CountChainActions(ctx, "bot", []string{"a", "other"}, time.Now().Add(-time.Minute))
	must(t, err)
	if n != 3 {
		t.Fatalf("count %d", n)
	}
	if n, _ := st.CountChainActions(ctx, "bot", []string{"zzz"}, time.Now().Add(-time.Minute)); n != 0 {
		t.Fatal("wrong action counted")
	}
	if n, _ := st.CountChainActions(ctx, "other", []string{"a"}, time.Now().Add(-time.Minute)); n != 0 {
		t.Fatal("wrong actor counted")
	}
	if n, _ := st.CountChainActions(ctx, "bot", []string{"a"}, time.Now().Add(time.Hour)); n != 0 {
		t.Fatal("future since counted")
	}

	// Runs: events grouped by session, newest activity first (session id breaks
	// ties); Pending settles when the parked call is decided; the client survives
	// onto every row.
	var last store.ChainEvent
	for _, ev := range []struct{ sess, action string }{
		{"run-a", store.ActionToolCallRequested}, {"run-a", store.ActionToolCallExecuted},
		{"run-b", store.ActionToolCallDenied},
		// an approver's denial settles the parked call, and is a denial
		{"run-f", store.ActionToolCallPending}, {"run-f", store.ActionApprovalDenied},
		{"run-c", store.ActionToolCallPending}, {"run-c", store.ActionApprovalGranted}, {"run-c", store.ActionToolCallRequested}, {"run-c", store.ActionToolCallExecuted}, {"run-c", store.ActionToolCallResumed},
		{"run-d", store.ActionToolCallPending},
		// decided rows BEFORE the pending one: both stores must floor the total, not the running value
		{"run-e", store.ActionApprovalGranted}, {"run-e", store.ActionApprovalExpired}, {"run-e", store.ActionToolCallPending},
	} {
		ev := ev
		// run-e must be the newest run: its first row waits for the clock to
		// pass run-d's, which a fast machine stamps in the same microsecond
		// (a tie is broken by session id, and run-d sorts first).
		if ev.sess == "run-e" && last.SessionID == "run-d" {
			for !time.Now().UTC().Truncate(time.Microsecond).After(last.TS) {
				time.Sleep(10 * time.Microsecond)
			}
		}
		row, err := st.AppendChainLinked(ctx, func(h *store.ChainEvent) store.ChainEvent {
			return store.ChainEvent{Actor: "bot", OnBehalfOf: "alice", Action: ev.action, Detail: "d", SessionID: ev.sess, Client: "cc/1", PrevHash: h.HMAC, HMAC: []byte{9}}
		})
		must(t, err)
		last = row
	}
	runA, err := st.ListChainBySession(ctx, "run-a")
	must(t, err)
	if len(runA) != 2 || runA[0].Client != "cc/1" || runA[0].SessionID != "run-a" {
		t.Fatalf("run-a: %+v", runA)
	}
	if none, _ := st.ListChainBySession(ctx, ""); len(none) != 0 {
		t.Fatal("empty session must match nothing")
	}
	runs, err := st.ListRuns(ctx, 0)
	must(t, err)
	byID := map[string]store.RunSummary{}
	for _, r := range runs {
		byID[r.SessionID] = r
	}
	if len(runs) != 6 || runs[0].SessionID != "run-e" {
		t.Fatalf("runs order: %+v", runs)
	}
	if e := byID["run-e"]; e.Pending != 0 {
		t.Fatalf("run-e pending must floor the total: %+v", e)
	}
	if a := byID["run-a"]; a.Events != 2 || a.Executed != 1 || a.Owner != "alice" || a.Client != "cc/1" {
		t.Fatalf("run-a: %+v", a)
	}
	if b := byID["run-b"]; b.Denied != 1 {
		t.Fatalf("run-b: %+v", b)
	}
	if c := byID["run-c"]; c.Pending != 0 || c.Executed != 1 || c.Events != 5 {
		t.Fatalf("run-c must have settled: %+v", c)
	}
	if d := byID["run-d"]; d.Pending != 1 {
		t.Fatalf("run-d: %+v", d)
	}
	if f := byID["run-f"]; f.Pending != 0 || f.Denied != 1 {
		t.Fatalf("run-f: a parked call an approver denied must be settled and denied: %+v", f)
	}
	if lim, _ := st.ListRuns(ctx, 1); len(lim) != 1 {
		t.Fatal("runs limit")
	}
}

func testResumeTokens(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC()
	tok := &store.ResumeToken{JTI: "j1", CallID: "c1", Subject: "agent-key:1", ExpiresAt: now.Add(time.Minute)}
	must(t, st.CreateResumeToken(ctx, tok))
	wantErr(t, st.CreateResumeToken(ctx, tok), store.ErrConflict)
	id, err := st.PeekResumeToken(ctx, "j1", "agent-key:1", now)
	must(t, err)
	if id != "c1" {
		t.Fatal(id)
	}
	_, err = st.PeekResumeToken(ctx, "j1", "agent-key:2", now)
	wantErr(t, err, store.ErrNotFound) // foreign subject
	_, err = st.PeekResumeToken(ctx, "j1", "agent-key:1", now.Add(2*time.Minute))
	wantErr(t, err, store.ErrNotFound) // expired
	// Extending moves the expiry later, never earlier.
	must(t, st.ExtendResumeToken(ctx, "j1", now.Add(10*time.Minute)))
	if _, err := st.PeekResumeToken(ctx, "j1", "agent-key:1", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("extended token should be live: %v", err)
	}
	must(t, st.ExtendResumeToken(ctx, "j1", now))
	if _, err := st.PeekResumeToken(ctx, "j1", "agent-key:1", now.Add(2*time.Minute)); err != nil {
		t.Fatal("extend must never shorten")
	}
	wantErr(t, st.ExtendResumeToken(ctx, "nope", now), store.ErrNotFound)
	must(t, st.CreateResumeToken(ctx, &store.ResumeToken{JTI: "old", CallID: "c0", Subject: "s", ExpiresAt: now.Add(-time.Hour)}))
	n, err := st.SweepResumeTokens(ctx, now)
	must(t, err)
	if n != 1 {
		t.Fatalf("swept %d", n)
	}
	if _, err := st.PeekResumeToken(ctx, "j1", "agent-key:1", now); err != nil {
		t.Fatal("live (extended) token swept")
	}
	_, err = st.ConsumeResumeToken(ctx, "j1", "agent-key:2", now)
	wantErr(t, err, store.ErrNotFound)
	id, err = st.ConsumeResumeToken(ctx, "j1", "agent-key:1", now)
	must(t, err)
	if id != "c1" {
		t.Fatal(id)
	}
	_, err = st.ConsumeResumeToken(ctx, "j1", "agent-key:1", now)
	wantErr(t, err, store.ErrTokenSpent)
	_, err = st.PeekResumeToken(ctx, "j1", "agent-key:1", now)
	wantErr(t, err, store.ErrTokenSpent)
}

func testPins(t *testing.T, st store.Store) {
	ctx := context.Background()
	tg := mkTarget(t, st, "up")
	wantErr(t, st.ReplacePins(ctx, 9999, nil), store.ErrNotFound)
	now := time.Now().UTC().Truncate(time.Microsecond)
	pins := []store.UpstreamPin{
		{TargetID: tg.ID, ToolName: "zeta", Hash: "h2", Description: "z", Schema: []byte(`{"type":"object"}`), PinnedAt: now, PinnedBy: "admin"},
		{TargetID: tg.ID, ToolName: "alpha", Hash: "h1", Description: "a", Schema: []byte(`{"type":"object","properties":{"sql":{"type":"string"}}}`), PinnedAt: now, PinnedBy: "admin"},
	}
	must(t, st.ReplacePins(ctx, tg.ID, pins))
	got, err := st.ListPins(ctx, tg.ID)
	must(t, err)
	if len(got) != 2 || got[0].ToolName != "alpha" || got[1].ToolName != "zeta" || string(got[0].Schema) == "" || got[0].PinnedBy != "admin" {
		t.Fatalf("%+v", got)
	}
	v1, err := st.PinsVersion(ctx)
	must(t, err)
	must(t, st.ReplacePins(ctx, tg.ID, pins[:1]))
	got, _ = st.ListPins(ctx, tg.ID)
	if len(got) != 1 || got[0].ToolName != "zeta" {
		t.Fatalf("replace: %+v", got)
	}
	v2, _ := st.PinsVersion(ctx)
	if v1 == v2 {
		t.Fatal("version must change on replace")
	}
	wantErr(t, st.DeletePin(ctx, tg.ID, "nope"), store.ErrNotFound)
	must(t, st.DeletePin(ctx, tg.ID, "zeta"))
	if got, _ := st.ListPins(ctx, tg.ID); got == nil || len(got) != 0 {
		t.Fatalf("delete pin: %+v (must be an empty non-nil slice)", got)
	}
	v3, _ := st.PinsVersion(ctx)
	if v3 == v2 {
		t.Fatal("version must change on delete")
	}
	must(t, st.ReplacePins(ctx, tg.ID, pins))
	all, _ := st.ListPins(ctx, 0)
	if len(all) != 2 {
		t.Fatal("list all")
	}
	must(t, st.DeleteTarget(ctx, tg.ID))
	all, _ = st.ListPins(ctx, 0)
	if len(all) != 0 {
		t.Fatal("pins not cascaded")
	}
}

func testKeyMaterial(t *testing.T, st store.Store) {
	ctx := context.Background()
	_, err := st.GetKeyMaterial(ctx, "k")
	wantErr(t, err, store.ErrNotFound)
	must(t, st.PutKeyMaterial(ctx, "k", "v1:sealed"))
	wantErr(t, st.PutKeyMaterial(ctx, "k", "v1:other"), store.ErrConflict)
	v, err := st.GetKeyMaterial(ctx, "k")
	must(t, err)
	if v != "v1:sealed" {
		t.Fatal(v)
	}
}

func testParkedCalls(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	p := &store.ParkedCall{CallID: "c1", Agent: "bot", Owner: "alice", KeyID: 7, Subject: "agent-key:7", SessionID: "s", Client: "cc/1", Tool: "ssh_exec",
		Args: []byte(`{"target":"prd","command":"uptime"}`), RuleID: "r", Reason: "why", Scope: "ssh:prd", Approvers: []string{"sre"}, JTI: "j", RequestedAt: now, ExpiresAt: now.Add(time.Minute),
		ToolVersion: "pin-abc"}
	must(t, st.CreateParkedCall(ctx, p))
	wantErr(t, st.CreateParkedCall(ctx, p), store.ErrConflict)
	got, err := st.GetParkedCall(ctx, "c1")
	must(t, err)
	// JSON is compared by value: a JSONB column may re-space or re-order keys.
	var args map[string]any
	if err := json.Unmarshal(got.Args, &args); err != nil || args["target"] != "prd" || args["command"] != "uptime" {
		t.Fatalf("args: %s %v", got.Args, err)
	}
	if got.Owner != "alice" || got.KeyID != 7 || got.Approvers[0] != "sre" || got.JTI != "j" || !got.ExpiresAt.Equal(now.Add(time.Minute)) || got.ToolVersion != "pin-abc" {
		t.Fatalf("%+v", got)
	}
	got.Approvers[0] = "mutated"
	again, _ := st.GetParkedCall(ctx, "c1")
	if again.Approvers[0] != "sre" {
		t.Fatal("stored row mutated")
	}
	old := &store.ParkedCall{CallID: "c0", Agent: "bot", Owner: "alice", Tool: "x", Args: []byte(`{}`), Approvers: []string{}, RequestedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)}
	must(t, st.CreateParkedCall(ctx, old))
	live, _ := st.ListParkedCalls(ctx, now)
	expired, _ := st.ListExpiredParkedCalls(ctx, now)
	if len(live) != 1 || live[0].CallID != "c1" || len(expired) != 1 || expired[0].CallID != "c0" {
		t.Fatalf("live %+v expired %+v", live, expired)
	}
	if n, _ := st.CountParkedCalls(ctx, "", now); n != 1 {
		t.Fatal(n)
	}
	if n, _ := st.CountParkedCalls(ctx, "agent-key:7", now); n != 1 {
		t.Fatal("per-subject count")
	}
	if n, _ := st.CountParkedCalls(ctx, "agent-key:8", now); n != 0 {
		t.Fatal("foreign subject counted")
	}
	must(t, st.DeleteParkedCall(ctx, "c1"))
	wantErr(t, st.DeleteParkedCall(ctx, "c1"), store.ErrNotFound) // the claim went to someone else
	_, err = st.GetParkedCall(ctx, "c1")
	wantErr(t, err, store.ErrNotFound)
}

func testCallOutcomes(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC()
	_, err := st.GetCallOutcome(ctx, "c1")
	wantErr(t, err, store.ErrNotFound)
	must(t, st.PutCallOutcome(ctx, "c1", "v1:sealed", now.Add(time.Minute)))
	must(t, st.PutCallOutcome(ctx, "c1", "v1:sealed2", now.Add(time.Minute))) // upsert
	must(t, st.PutCallOutcome(ctx, "c2", "v1:old", now.Add(-time.Minute)))
	v, err := st.GetCallOutcome(ctx, "c1")
	must(t, err)
	if v != "v1:sealed2" {
		t.Fatal(v)
	}
	n, err := st.SweepCallOutcomes(ctx, now)
	must(t, err)
	if n != 1 {
		t.Fatal(n)
	}
	_, err = st.GetCallOutcome(ctx, "c2")
	wantErr(t, err, store.ErrNotFound)
	must(t, st.DeleteCallOutcome(ctx, "c1"))
	wantErr(t, st.DeleteCallOutcome(ctx, "c1"), store.ErrNotFound)
}

func testCallArgs(t *testing.T, st store.Store) {
	ctx := context.Background()
	_, err := st.GetCallArgs(ctx, "h1")
	wantErr(t, err, store.ErrNotFound)
	must(t, st.PutCallArgs(ctx, "h1", json.RawMessage(`{"command":"uptime","target":"web"}`)))
	must(t, st.PutCallArgs(ctx, "h1", json.RawMessage(`{"other":true}`))) // same hash: first write wins, no error
	got, err := st.GetCallArgs(ctx, "h1")
	must(t, err)
	var m map[string]any
	if err := json.Unmarshal(got, &m); err != nil || m["command"] != "uptime" || m["other"] != nil {
		t.Fatalf("%s %v", got, err)
	}
	must(t, st.PutCallArgs(ctx, "h2", nil))
	if got, _ := st.GetCallArgs(ctx, "h2"); len(got) == 0 {
		t.Fatal("empty args must round-trip as an object")
	}
}
