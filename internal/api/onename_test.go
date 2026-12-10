package api_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestOneNamePerPerson is PAMv2's Phase 9 (finding CX) at the API: a person
// created in capitals is stored in the one spelling every sign-in source
// names them with, a grant and a safe membership typed in capitals name that
// one spelling, and the grant admits the person however they were typed, as
// SubjectMatches and the reach query read it.
func TestOneNamePerPerson(t *testing.T) {
	srv, st := newTestServerStore(t)
	ctx := context.Background()
	if code, body := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "Carol.Jones@Corp.example", "role": "user"}); code != http.StatusCreated {
		t.Fatalf("create a person: %d %s", code, body)
	}
	u, err := st.GetUserByUsername(ctx, "carol.jones@corp.example")
	if err != nil {
		t.Fatalf("the person is not under the one spelling: %v", err)
	}
	tg := &store.Target{Name: "web-01", Host: "10.0.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/targets/%d/grants", tg.ID), testAPIKey, map[string]any{"subject_type": "user", "subject": "CAROL.JONES@corp.example"}); code != http.StatusCreated {
		t.Fatalf("grant: %d %s", code, body)
	}
	grants, err := st.ListTargetGrants(ctx, tg.ID)
	if err != nil || len(grants) != 1 || grants[0].Subject != u.Username {
		t.Fatalf("the grant names %+v (%v), want %q", grants, err, u.Username)
	}
	for _, spelled := range []string{"carol.jones@corp.example", "Carol.Jones@Corp.example", " CAROL.JONES@CORP.EXAMPLE "} {
		p := &auth.Principal{Name: spelled, Role: auth.RoleUser}
		if !auth.SubjectMatches(p, grants[0].SubjectType, grants[0].Subject) {
			t.Errorf("the grant does not admit %q", spelled)
		}
		subs := auth.GrantSubjects(p)
		reach, _, err := st.ReachGrantSnapshot(ctx, subs)
		if err != nil || len(reach) != 1 {
			t.Errorf("the reach query for %q: %+v %v", spelled, reach, err)
		}
	}
	if auth.SubjectMatches(&auth.Principal{Name: "carol", Role: auth.RoleUser}, grants[0].SubjectType, grants[0].Subject) {
		t.Fatal("another person matched")
	}
}
