package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/auth"
)

// TestALockStopsADirectoryUserWhoseRowHasCapitals is the incident an
// administrator actually has. Someone signs in through the directory, which
// names them in lower case. Their local row was created by provisioning with
// the capitals of their e-mail address. The administrator locks the row. The
// lock used to be looked up by the exact text of the name at sign-in and again
// on every request, found nothing, and the person kept working. It must refuse
// the sign-in, and end the session they already had.
func TestALockStopsADirectoryUserWhoseRowHasCapitals(t *testing.T) {
	dir := fakeAuthenticator{username: "alice@corp.example", password: "pw", role: auth.RoleUser}
	srv, st := newTestServerAuthn(t, dir)
	status, data := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "Alice@Corp.Example", "role": "user"})
	if status != http.StatusCreated {
		t.Fatalf("create the provisioned row: %d %s", status, data)
	}
	rowID := int64(jsonMap(t, data)["id"].(float64))

	status, data = do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "alice@corp.example", "password": "pw"})
	session, _ := jsonMap(t, data)["token"].(string)
	if status != http.StatusCreated || session == "" {
		t.Fatalf("directory sign-in before the lock: %d %s", status, data)
	}
	if status, _ := do(t, srv, http.MethodGet, "/api/me", session, nil); status != http.StatusOK {
		t.Fatalf("the session before the lock: %d", status)
	}

	if err := st.SetUserLock(context.Background(), rowID, "incident", nil); err != nil {
		t.Fatal(err)
	}
	if status, _ := do(t, srv, http.MethodGet, "/api/me", session, nil); status == http.StatusOK {
		t.Fatal("the row is locked and the session the person already had still works")
	}
	status, data = do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "alice@corp.example", "password": "pw"})
	if status == http.StatusCreated || strings.Contains(string(data), `"token"`) {
		t.Fatalf("the row is locked and the person signed in again: %d %s", status, data)
	}
}
