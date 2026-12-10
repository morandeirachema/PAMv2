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

// TestTokensAPersonMakesForThemselves is PAMv2's Phase 11: a person with a
// local row makes, lists and revokes their own tokens; each expires within
// the ceiling, acts as them with exactly their rights, and cannot make
// another; it stops with its owner's row and at its expiry; an administrator
// sees everyone's and revokes any; every step is on record.
func TestTokensAPersonMakesForThemselves(t *testing.T) {
	srv, st := newTestServerStore(t)
	ctx := context.Background()
	var pat struct {
		Token string `json:"token"`
		User  struct {
			ID int64 `json:"id"`
		} `json:"user"`
	}
	code, body := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "pat", "role": "user"})
	if code != http.StatusCreated {
		t.Fatalf("create pat: %d %s", code, body)
	}
	m := jsonMap(t, body)
	pat.Token = m["token"].(string)

	mint := func(key, name string, days int) (int, map[string]any) {
		t.Helper()
		code, body := do(t, srv, http.MethodPost, "/api/me/tokens", key, map[string]any{"name": name, "expires_in_days": days})
		if code != http.StatusCreated {
			return code, nil
		}
		return code, jsonMap(t, body)
	}
	if code, _ := mint(testAPIKey, "ci", 30); code != http.StatusForbidden {
		t.Fatalf("the bootstrap key made a personal token: %d", code)
	}
	for _, days := range []int{0, 91, -1} {
		if code, _ := mint(pat.Token, "ci", days); code != http.StatusUnprocessableEntity {
			t.Fatalf("expires_in_days %d: %d", days, code)
		}
	}
	code, made := mint(pat.Token, "ci", 30)
	if code != http.StatusCreated {
		t.Fatalf("pat's token: %d", code)
	}
	personal := made["token"].(string)
	if len(personal) < 5 || personal[:5] != auth.PersonTokenPrefix {
		t.Fatalf("a personal token without the prefix: %q…", personal[:5])
	}
	if code, _ := mint(pat.Token, "ci", 30); code != http.StatusConflict {
		t.Fatalf("a second token of the same name: %d", code)
	}
	// It acts as pat, with pat's rights and no more.
	if code, body := do(t, srv, http.MethodGet, "/api/me", personal, nil); code != http.StatusOK || jsonMap(t, body)["name"] != "pat" {
		t.Fatalf("the personal token's identity: %d %s", code, body)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/tokens", personal, nil); code != http.StatusForbidden {
		t.Fatalf("a user's personal token read everyone's tokens: %d", code)
	}
	if code, _ := mint(personal, "child", 30); code != http.StatusForbidden {
		t.Fatalf("a personal token made another: %d", code)
	}
	// Listed by its owner and by an administrator, never with the secret.
	code, body = do(t, srv, http.MethodGet, "/api/me/tokens", pat.Token, nil)
	if code != http.StatusOK || containsBytes(body, personal) {
		t.Fatalf("pat's list: %d %s", code, body)
	}
	code, body = do(t, srv, http.MethodGet, "/api/tokens", testAPIKey, nil)
	if code != http.StatusOK || containsBytes(body, personal) || !containsBytes(body, `"name":"ci"`) {
		t.Fatalf("the administrator's list: %d %s", code, body)
	}
	// It stops with its owner's row.
	u, err := st.GetUserByUsername(ctx, "pat")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateUserActive(ctx, u.ID, false); err != nil {
		t.Fatal(err)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/me", personal, nil); code != http.StatusUnauthorized {
		t.Fatalf("a deactivated person's token: %d", code)
	}
	if err := st.UpdateUserActive(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	// And at its expiry.
	expired := "pamt_expired-for-the-test"
	if err := st.CreatePersonalToken(ctx, &store.PersonalToken{Username: "pat", Name: "old", TokenHash: auth.TokenHash(expired), ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/me", expired, nil); code != http.StatusUnauthorized {
		t.Fatalf("an expired token: %d", code)
	}
	// Revoked by its owner; another's is not theirs to revoke.
	id := int64(made["personal_token"].(map[string]any)["id"].(float64))
	code, other := mint(pat.Token, "laptop", 7)
	if code != http.StatusCreated {
		t.Fatalf("a second token: %d", code)
	}
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/me/tokens/%d", id), pat.Token, nil); code != http.StatusNoContent {
		t.Fatalf("pat revokes theirs: %d", code)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/me", personal, nil); code != http.StatusUnauthorized {
		t.Fatalf("a revoked token: %d", code)
	}
	otherID := int64(other["personal_token"].(map[string]any)["id"].(float64))
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/tokens/%d", otherID), testAPIKey, nil); code != http.StatusNoContent {
		t.Fatalf("the administrator revokes one: %d", code)
	}
	if n := auditContaining(t, st, "token.create", `user:"pat"`); n != 2 {
		t.Fatalf("token.create rows: %d", n)
	}
	if n := auditContaining(t, st, "token.revoke", `user:"pat"`); n != 2 {
		t.Fatalf("token.revoke rows: %d", n)
	}
}

// auditContaining counts the rows of an action whose detail holds part.
func auditContaining(t *testing.T, st store.Store, action, part string) int {
	t.Helper()
	events, err := st.ListAudit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range events {
		if e.Action == action && indexOf(e.Detail, part) >= 0 {
			n++
		}
	}
	return n
}

func containsBytes(b []byte, s string) bool {
	return len(s) > 0 && string(b) != "" && indexOf(string(b), s) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
