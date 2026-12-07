package pgstore_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/agents/auth"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/pgstore"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestAPersonsGrantNamingAnAgentBecomesTheAgents (PAMv2's Phase 5, step 5b):
// a person's grant ("user") no longer names an agent, so migration 0056 makes
// each grant that named one of this program's agents the agent's, keeping its
// scope; a copy the agent already holds goes, and a name a person of the
// server holds stays theirs.
func TestAPersonsGrantNamingAnAgentBecomesTheAgents(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)
	st, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bot", "carol"} {
		if err := st.CreateAgentKey(ctx, &store.AgentKey{Name: name, Owner: "alice", TokenHash: auth.TokenHash(name + "-token")}); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	srv, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if err := srv.CreateUser(ctx, &serverstore.User{Username: "carol", Role: "user", Active: true, TokenHash: auth.TokenHash("carol-person")}); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, name := range []string{"t1", "t2"} {
		tg := &serverstore.Target{Name: name, Host: "10.0.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}
		if err := srv.CreateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, tg.ID)
	}
	for _, g := range []serverstore.TargetGrant{
		{TargetID: ids[0], SubjectType: "user", Subject: "bot"},
		{TargetID: ids[1], SubjectType: "user", Subject: "bot"},
		{TargetID: ids[1], SubjectType: serverstore.GrantSubjectAgent, Subject: "bot"},
		{TargetID: ids[0], SubjectType: "user", Subject: "carol"},
	} {
		if err := srv.CreateTargetGrant(ctx, &g); err != nil {
			t.Fatal(err)
		}
	}
	// Run 0056 again, as on the first start of the step that brings it.
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `DELETE FROM public.schema_migrations WHERE version = 'broker/0056_agent_grants'`); err != nil {
		t.Fatal(err)
	}
	again, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatalf("the agent broker's next start: %v", err)
	}
	again.Close()
	kinds := func(target int64) map[string]string {
		gs, err := srv.ListTargetGrants(ctx, target)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, g := range gs {
			if prev, dup := out[g.Subject]; dup {
				t.Fatalf("target %d grants %s twice (%s and %s)", target, g.Subject, prev, g.SubjectType)
			}
			out[g.Subject] = g.SubjectType
		}
		return out
	}
	if got := kinds(ids[0]); got["bot"] != serverstore.GrantSubjectAgent || got["carol"] != "user" {
		t.Fatalf("t1: %v (bot's grant is the agent's, carol's stays the person's)", got)
	}
	if got := kinds(ids[1]); len(got) != 1 || got["bot"] != serverstore.GrantSubjectAgent {
		t.Fatalf("t2: %v (the person's copy of the agent's grant goes)", got)
	}
}
