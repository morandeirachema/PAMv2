package api_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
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

// TestNobodyApprovesTheirOwnRequestUnderAnotherSpelling proves four-eyes names
// a person, not a spelling. Someone who signs in through the directory is
// "alice@corp.example"; the same person's provisioned row, with the approver
// role and a token, is "Alice@Corp.Example". Requester and approver used to be
// compared as text, so the request filed under the first name could be
// approved under the second: one person, both sets of eyes.
func TestNobodyApprovesTheirOwnRequestUnderAnotherSpelling(t *testing.T) {
	dir := fakeAuthenticator{username: "alice@corp.example", password: "pw", role: auth.RoleUser}
	srv, _ := newTestServerAuthn(t, dir)
	_, td := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": "prod-db", "host": "10.0.0.9", "port": 22, "os_type": "linux", "protocol": "ssh", "require_approval": true,
	})
	targetID := int64(jsonMap(t, td)["id"].(float64))
	status, data := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "Alice@Corp.Example", "role": "approver"})
	otherSpelling, _ := jsonMap(t, data)["token"].(string)
	if status != http.StatusCreated || otherSpelling == "" {
		t.Fatalf("create the row with the approver role: %d %s", status, data)
	}

	_, data = do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "alice@corp.example", "password": "pw"})
	session, _ := jsonMap(t, data)["token"].(string)
	status, data = do(t, srv, http.MethodPost, "/api/access-requests", session, map[string]any{"target_id": targetID, "reason": "maintenance"})
	if status != http.StatusCreated {
		t.Fatalf("file the request as the directory user: %d %s", status, data)
	}
	reqID := int64(jsonMap(t, data)["id"].(float64))

	status, data = do(t, srv, http.MethodPost, "/api/access-requests/"+strconv.FormatInt(reqID, 10)+"/approve", otherSpelling, nil)
	if status != http.StatusForbidden || !strings.Contains(string(data), "four-eyes") {
		t.Fatalf("the requester approved their own request under another spelling of their name: %d %s", status, data)
	}
	// Somebody else can.
	other := seedUser(t, srv, "bob", "approver")
	if status, data := do(t, srv, http.MethodPost, "/api/access-requests/"+strconv.FormatInt(reqID, 10)+"/approve", other, nil); status != http.StatusOK {
		t.Fatalf("a different person approving: %d %s", status, data)
	}
}

// TestALocalNameIsTakenWhateverItsCapitals proves two local users cannot differ
// only in case: every control that names a person would have to guess which of
// them it meant. SCIM says the same of userName.
func TestALocalNameIsTakenWhateverItsCapitals(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{})
	if status, data := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "carol", "role": "user"}); status != http.StatusCreated {
		t.Fatalf("create carol: %d %s", status, data)
	}
	for _, name := range []string{"Carol", "CAROL"} {
		status, data := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": name, "role": "user"})
		if status != http.StatusConflict {
			t.Fatalf("create %q beside carol: %d %s; want 409", name, status, data)
		}
	}
	// A name that differs only by a space at either end is not a name at all:
	// it is refused for what it is, whether or not it collides with anyone.
	for _, name := range []string{" carol", "carol ", " dave "} {
		status, data := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": name, "role": "user"})
		if status != http.StatusUnprocessableEntity {
			t.Fatalf("create %q: %d %s; want 422", name, status, data)
		}
	}
}
