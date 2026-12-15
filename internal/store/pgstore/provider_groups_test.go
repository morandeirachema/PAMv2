package pgstore_test

import (
	"context"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestProviderGroupsFromBefore is migration 0099 (PAMv2's Phase 23) on a
// database written before it: a row's groups, its sign-in's and a session's
// read as they did, because how they are stored did not change; a SCIM key
// from before manages no groups; and the row's groups can then be changed.
func TestProviderGroupsFromBefore(t *testing.T) {
	dsn := scratchDB(t)
	ctx := context.Background()
	before := pgstore.ServerTrack()
	before.Last = "0098"
	if err := pgstore.MigrateTracks(ctx, dsn, before); err != nil {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	for _, q := range []string{
		`INSERT INTO users (username, role, token_hash, active, groups, signin_groups) VALUES ('ada', 'approver', 'h-ada', true, ARRAY['dbas', 'ops'], ARRAY['dbas', 'staff'])`,
		`INSERT INTO sessions (username, role, token_hash, expires_at, groups) VALUES ('ada', 'approver', 'sess-before', now() + interval '1 hour', ARRAY['dbas', 'staff'])`,
		`INSERT INTO scim_keys (name, owner, token_hash) VALUES ('okta', 'idp-team', 'scim-before')`,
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
	if err != nil || !slices.Equal(u.Groups, []string{"dbas", "ops"}) || !slices.Equal(u.SignInGroups, []string{"dbas", "staff"}) {
		t.Fatalf("ada's groups after 0099: %+v %v", u, err)
	}
	if s, err := st.GetSessionByTokenHash(ctx, "sess-before"); err != nil || !slices.Equal(s.Groups, []string{"dbas", "staff"}) {
		t.Fatalf("a session from before: %+v %v", s, err)
	}
	k, err := st.GetScimKeyByTokenHash(ctx, "scim-before")
	if err != nil || k.ManageGroups {
		t.Fatalf("a SCIM key from before manages groups: %+v %v", k, err)
	}
	if in, err := st.ListUsersInGroup(ctx, "dbas"); err != nil || len(in) != 1 || in[0].Username != "ada" {
		t.Fatalf("the members of a group from before: %+v %v", in, err)
	}
	if groups, err := st.ListScimGroups(ctx); err != nil || len(groups) != 0 {
		t.Fatalf("a provider's groups before any was pushed: %+v %v", groups, err)
	}
	if _, after, err := st.UpdateUserGroups(ctx, u.ID, func(cur []string) []string {
		return slices.DeleteFunc(cur, func(g string) bool { return g == "dbas" })
	}); err != nil || !slices.Equal(after, []string{"ops"}) {
		t.Fatalf("leaving a group held from before: %v %v", after, err)
	}
	if s, err := st.GetSessionByTokenHash(ctx, "sess-before"); err != nil || !slices.Equal(s.Groups, []string{"staff"}) {
		t.Fatalf("the session after leaving: %+v %v", s, err)
	}
}
