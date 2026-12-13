package pgstore_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestGroupsFromBefore is migration 0092 (PAMv2's Phase 16) on a database
// written before it: a row's approver groups take their one spelling, without
// duplicates; a session signed in before reads with no groups; and a label
// rule, a deny rule among them, may name a group.
func TestGroupsFromBefore(t *testing.T) {
	dsn := scratchDB(t)
	ctx := context.Background()
	before := pgstore.ServerTrack()
	before.Last = "0091"
	if err := pgstore.MigrateTracks(ctx, dsn, before); err != nil {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	for _, q := range []string{
		`INSERT INTO users (username, role, token_hash, active, groups) VALUES ('ada', 'approver', 'h-ada', true, ARRAY['DBAs', ' dbas ', 'Ops', ''])`,
		`INSERT INTO sessions (username, role, token_hash, expires_at) VALUES ('ada', 'approver', 'sess-before', now() + interval '1 hour')`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	st, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the server does not start: %v", err)
	}
	defer st.Close()
	u, err := st.GetUserByUsername(ctx, "ada")
	if err != nil || len(u.Groups) != 2 || u.Groups[0] != "dbas" || u.Groups[1] != "ops" {
		t.Fatalf("ada's groups after 0092: %+v %v", u, err)
	}
	s, err := st.GetSessionByTokenHash(ctx, "sess-before")
	if err != nil || len(s.Groups) != 0 {
		t.Fatalf("a session from before: %+v %v", s, err)
	}
	if err := st.CreateLabelRule(ctx, &store.LabelRule{Selector: "env=prod", SubjectType: store.GrantSubjectGroup, Subject: "cn=dbas,dc=corp", Effect: store.GrantDeny}); err != nil {
		t.Fatalf("a deny rule naming a group: %v", err)
	}
	if err := st.CreateRestrictionRule(ctx, &store.RestrictionRule{SubjectType: store.GrantSubjectGroup, Subject: "cn=dbas,dc=corp", Subprotocol: "*", Pattern: "rm", Action: "kill", CreatedBy: "t"}); err != nil {
		t.Fatalf("a restriction rule naming a group: %v", err)
	}
}
