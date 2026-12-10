package api_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestWhoHoldsTheMostPrivilege is PAMv2's Phase 13: people and agents ranked
// together from the one inventory and its grants, most privilege first, each
// entry traced to what gives it: an administrator first, then the person who
// reaches a critical target (just in time) and others (standing), then the
// agent granted one target, and last the person whose reach is only what is
// open to everyone.
func TestWhoHoldsTheMostPrivilege(t *testing.T) {
	srv, st := newTestServerStore(t)
	ctx := context.Background()
	mk := func(name, role string) {
		if err := st.CreateUser(ctx, &store.User{Username: name, Role: role, Active: true, TokenHash: auth.TokenHash(name + "-t")}); err != nil {
			t.Fatal(err)
		}
	}
	mk("root", "admin")
	mk("ann", "user")
	mk("zed", "user")
	target := func(name string, critical bool) int64 {
		tg := &store.Target{Name: name, Host: "10.0.0.1", Port: 22, OSType: "linux", Protocol: "ssh", Critical: critical}
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateCredential(ctx, &store.Credential{TargetID: tg.ID, Username: "svc", SecretType: store.SecretTypePassword, SecretEnc: "v2:x"}); err != nil {
			t.Fatal(err)
		}
		return tg.ID
	}
	vault, web, ci := target("vault-db", true), target("web-01", false), target("ci-01", false)
	soon := time.Now().Add(time.Hour)
	for _, g := range []store.TargetGrant{
		{TargetID: vault, SubjectType: "user", Subject: "ann", ExpiresAt: &soon},
		{TargetID: web, SubjectType: "user", Subject: "ann"},
		{TargetID: ci, SubjectType: store.GrantSubjectAgent, Subject: "bot"},
	} {
		if err := st.CreateTargetGrant(ctx, &g); err != nil {
			t.Fatal(err)
		}
	}
	code, body := do(t, srv, http.MethodGet, "/api/access/ranking", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("ranking: %d %s", code, body)
	}
	var order []string
	byName := map[string]map[string]any{}
	for _, x := range jsonMap(t, body)["subjects"].([]any) {
		m := x.(map[string]any)
		key := fmt.Sprintf("%s/%s", m["kind"], m["name"])
		order = append(order, key)
		byName[key] = m
	}
	want := []string{"person/root", "person/ann", "agent/bot", "person/zed"}
	if fmt.Sprint(order) != fmt.Sprint(want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	ann := byName["person/ann"]
	// ci-01's only grant is an agent's, which gates no person: under the
	// default policy it is open to her, and the trace says so (via open).
	if ann["targets"].(float64) != 3 || ann["critical"].(float64) != 1 || ann["just_in_time"].(float64) != 1 || ann["standing"].(float64) != 2 || ann["secrets"].(float64) != 0 || ann["administrative"] != false {
		t.Fatalf("ann: %v", ann)
	}
	if root := byName["person/root"]; root["administrative"] != true || root["secrets"].(float64) != 3 {
		t.Fatalf("root: %v", root)
	}
	bot := byName["agent/bot"]
	reaches := bot["reaches"].([]any)
	if bot["targets"].(float64) != 1 || len(reaches) != 1 || reaches[0].(map[string]any)["subject_type"] != "agent" || reaches[0].(map[string]any)["target"] != "ci-01" {
		t.Fatalf("bot, traced: %v", bot)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/access/ranking?limit=0", testAPIKey, nil); code != http.StatusBadRequest {
		t.Fatalf("limit 0: %d", code)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/access/ranking", "zed-t", nil); code != http.StatusForbidden {
		t.Fatalf("a user read the ranking: %d", code)
	}
}
