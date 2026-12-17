package storetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// providerGroupsContract is PAMv2's Phase 23 in the store: a row's groups
// change while the row is held, so changes made at once all hold; what a
// change takes away leaves the row's sign-in groups and the person's login
// sessions with it; a group's members are found by it; a provider's groups
// are rows with one name each; and a SCIM key says whether it manages them.
func providerGroupsContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	u := &store.User{Username: "pg-ana", Role: "user", TokenHash: "pg-ana-token", Groups: []string{"dbas"}}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	other := &store.User{Username: "pg-ben", Role: "user", TokenHash: "pg-ben-token"}
	if err := st.CreateUser(ctx, other); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	// The rest of the contract counts rows: leave none behind.
	defer func() {
		for _, x := range []*store.User{u, other} {
			if _, err := st.DeleteSessionsByUsername(ctx, x.Username); err != nil {
				t.Errorf("DeleteSessionsByUsername: %v", err)
			}
			if err := st.DeleteUser(ctx, x.ID); err != nil {
				t.Errorf("DeleteUser: %v", err)
			}
		}
	}()
	if err := st.SetUserSignInGroups(ctx, u.ID, []string{"dbas", "staff"}); err != nil {
		t.Fatalf("SetUserSignInGroups: %v", err)
	}
	sess := func(name, hash string, groups ...string) {
		t.Helper()
		if err := st.CreateSession(ctx, &store.Session{Username: name, Role: "user", TokenHash: hash, ExpiresAt: time.Now().Add(time.Hour), Groups: groups}); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
	}
	sess(u.Username, "pg-ana-sess", "dbas", "staff")
	sess(other.Username, "pg-ben-sess", "dbas")

	// A change sees the row as it is and answers what it becomes.
	before, after, err := st.UpdateUserGroups(ctx, u.ID, func(cur []string) []string {
		if !slices.Equal(cur, []string{"dbas"}) {
			t.Errorf("the change was given %v", cur)
		}
		return append(cur, "ops")
	})
	if err != nil || !slices.Equal(before, []string{"dbas"}) || !slices.Equal(after, []string{"dbas", "ops"}) {
		t.Fatalf("adding a group: %v -> %v, %v", before, after, err)
	}
	if got, err := st.GetUser(ctx, u.ID); err != nil || !slices.Equal(got.Groups, []string{"dbas", "ops"}) || !slices.Equal(got.SignInGroups, []string{"dbas", "staff"}) {
		t.Fatalf("after adding: %+v %v", got, err)
	}

	// Leaving a group takes it from the row, from what the last sign-in
	// asserted and from the person's sessions, and from nobody else's.
	before, after, err = st.UpdateUserGroups(ctx, u.ID, func(cur []string) []string {
		return slices.DeleteFunc(cur, func(g string) bool { return g == "dbas" })
	})
	if err != nil || !slices.Equal(before, []string{"dbas", "ops"}) || !slices.Equal(after, []string{"ops"}) {
		t.Fatalf("leaving a group: %v -> %v, %v", before, after, err)
	}
	got, err := st.GetUser(ctx, u.ID)
	if err != nil || !slices.Equal(got.Groups, []string{"ops"}) || !slices.Equal(got.SignInGroups, []string{"staff"}) {
		t.Fatalf("after leaving: %+v %v", got, err)
	}
	if s, err := st.GetSessionByTokenHash(ctx, "pg-ana-sess"); err != nil || !slices.Equal(s.Groups, []string{"staff"}) {
		t.Fatalf("the session of who left: %+v %v", s, err)
	}
	if s, err := st.GetSessionByTokenHash(ctx, "pg-ben-sess"); err != nil || !slices.Equal(s.Groups, []string{"dbas"}) {
		t.Fatalf("another person's session: %+v %v", s, err)
	}

	// Members are the rows that hold the group; a sign-in's word is not one.
	if _, _, err := st.UpdateUserGroups(ctx, other.ID, func([]string) []string { return []string{"ops"} }); err != nil {
		t.Fatal(err)
	}
	in, err := st.ListUsersInGroup(ctx, "ops")
	if err != nil || len(in) != 2 || in[0].ID != u.ID || in[1].ID != other.ID {
		t.Fatalf("ListUsersInGroup(ops): %+v %v", in, err)
	}
	if in, err := st.ListUsersInGroup(ctx, "staff"); err != nil || len(in) != 0 {
		t.Fatalf("a group only a sign-in asserted has members: %+v %v", in, err)
	}

	// To nothing, and for nobody.
	if _, after, err := st.UpdateUserGroups(ctx, other.ID, func([]string) []string { return nil }); err != nil || len(after) != 0 {
		t.Fatalf("to no groups: %v %v", after, err)
	}
	if got, err := st.GetUser(ctx, other.ID); err != nil || len(got.Groups) != 0 {
		t.Fatalf("after clearing: %+v %v", got, err)
	}
	if _, _, err := st.UpdateUserGroups(ctx, 999999, func(c []string) []string { return c }); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("UpdateUserGroups missing: want ErrNotFound, got %v", err)
	}
	// Held to a role (FM, the review of 2026-12-16): a row whose role is not
	// the one named, read under the same hold, is not changed.
	if _, _, err := st.UpdateUserGroups(store.WithGroupsRoleGuard(ctx, "admin"), other.ID, func(c []string) []string { return append(c, "guarded") }); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a change held to another role: want ErrConflict, got %v", err)
	}
	if got, _ := st.GetUser(ctx, other.ID); slices.Contains(got.Groups, "guarded") {
		t.Fatalf("a change held to another role was made: %v", got.Groups)
	}
	if _, after, err := st.UpdateUserGroups(store.WithGroupsRoleGuard(ctx, other.Role), other.ID, func(c []string) []string { return append(c, "guarded") }); err != nil || !slices.Contains(after, "guarded") {
		t.Fatalf("a change held to the row's own role: %v %v", after, err)
	}
	if _, _, err := st.UpdateUserGroups(ctx, other.ID, func([]string) []string { return nil }); err != nil {
		t.Fatal(err)
	}

	// Two updates at once both hold: many changes to one row, made together,
	// each adding its own group.
	const n = 24
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, err := st.UpdateUserGroups(ctx, other.ID, func(cur []string) []string {
				return append(cur, fmt.Sprintf("team-%02d", i))
			})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("a change made beside others: %v", err)
		}
	}
	if got, err := st.GetUser(ctx, other.ID); err != nil || len(got.Groups) != n {
		t.Fatalf("%d changes at once left %d groups: %v %v", n, len(got.Groups), got.Groups, err)
	}

	// A provider's groups.
	g := &store.ScimGroup{Name: "dbas", DisplayName: "DBAs", ExternalID: "ext-1", CreatedBy: "scim:okta"}
	if err := st.CreateScimGroup(ctx, g); err != nil || g.ID == 0 || g.CreatedAt.IsZero() || g.UpdatedAt.IsZero() {
		t.Fatalf("CreateScimGroup: %+v %v", g, err)
	}
	if err := st.CreateScimGroup(ctx, &store.ScimGroup{Name: "dbas", DisplayName: "dbas"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second group of one name: want ErrConflict, got %v", err)
	}
	if err := st.CreateScimGroup(ctx, &store.ScimGroup{Name: "other", DisplayName: "Other", ExternalID: "ext-1"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second group of one external id: want ErrConflict, got %v", err)
	}
	g2 := &store.ScimGroup{Name: "ops", DisplayName: "Ops"}
	g3 := &store.ScimGroup{Name: "net", DisplayName: "Net"}
	for _, x := range []*store.ScimGroup{g2, g3} {
		if err := st.CreateScimGroup(ctx, x); err != nil {
			t.Fatalf("groups with no external id do not collide: %v", err)
		}
	}
	if by, err := st.GetScimGroup(ctx, g.ID); err != nil || by.Name != "dbas" || by.DisplayName != "DBAs" || by.ExternalID != "ext-1" || by.CreatedBy != "scim:okta" {
		t.Fatalf("GetScimGroup: %+v %v", by, err)
	}
	if _, err := st.GetScimGroup(ctx, 999999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetScimGroup missing: want ErrNotFound, got %v", err)
	}
	if all, err := st.ListScimGroups(ctx); err != nil || len(all) != 3 || all[0].ID != g.ID || all[2].ID != g3.ID {
		t.Fatalf("ListScimGroups: %+v %v", all, err)
	}
	if err := st.UpdateScimGroup(ctx, g2.ID, "OPS", "ext-1"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("taking another group's external id: want ErrConflict, got %v", err)
	}
	if err := st.UpdateScimGroup(ctx, g2.ID, "OPS", "ext-2"); err != nil {
		t.Fatalf("UpdateScimGroup: %v", err)
	}
	if by, err := st.GetScimGroup(ctx, g2.ID); err != nil || by.Name != "ops" || by.DisplayName != "OPS" || by.ExternalID != "ext-2" || by.UpdatedAt.Before(by.CreatedAt) {
		t.Fatalf("after UpdateScimGroup: %+v %v", by, err)
	}
	if err := st.UpdateScimGroup(ctx, 999999, "x", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("UpdateScimGroup missing: want ErrNotFound, got %v", err)
	}
	for _, x := range []*store.ScimGroup{g, g2, g3} {
		if err := st.DeleteScimGroup(ctx, x.ID); err != nil {
			t.Fatalf("DeleteScimGroup: %v", err)
		}
	}
	if err := st.DeleteScimGroup(ctx, g.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("DeleteScimGroup again: want ErrNotFound, got %v", err)
	}
	// Deleting a group takes its name from nobody's row.
	if got, err := st.GetUser(ctx, u.ID); err != nil || !slices.Equal(got.Groups, []string{"ops"}) {
		t.Fatalf("a row after its group was deleted: %+v %v", got, err)
	}

	// A key says whether it manages groups, and one made without asking does
	// not.
	k := &store.ScimKey{Name: "pg-groups", TokenHash: "pg-scim-groups", ManageGroups: true}
	plain := &store.ScimKey{Name: "pg-roster", TokenHash: "pg-scim-roster"}
	for _, x := range []*store.ScimKey{k, plain} {
		if err := st.CreateScimKey(ctx, x); err != nil {
			t.Fatalf("CreateScimKey: %v", err)
		}
	}
	if by, err := st.GetScimKeyByTokenHash(ctx, "pg-scim-groups"); err != nil || !by.ManageGroups {
		t.Fatalf("a key made for groups: %+v %v", by, err)
	}
	if by, err := st.GetScimKeyByTokenHash(ctx, "pg-scim-roster"); err != nil || by.ManageGroups {
		t.Fatalf("a key made for the roster: %+v %v", by, err)
	}
	keys, err := st.ListScimKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range keys {
		if x.ID == k.ID && !x.ManageGroups || x.ID == plain.ID && x.ManageGroups {
			t.Fatalf("ListScimKeys: %+v", x)
		}
	}
	for _, x := range []*store.ScimKey{k, plain} {
		if err := st.DeleteScimKey(ctx, x.ID); err != nil {
			t.Fatal(err)
		}
	}
}
