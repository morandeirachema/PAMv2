package api_test

import (
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// The fixes of the audit of 2026-12-10, each proven here to fail without it.

// TestAnUnfinishedSignInMakesNoCredential: where a second factor is required,
// the session a password alone gives (enrolment only) can enrol a factor and
// nothing else: it mints no personal token and registers no SSH key, either
// of which would be a whole identity without the factor.
func TestAnUnfinishedSignInMakesNoCredential(t *testing.T) {
	srv, _ := newTestServerOpts(t, fakeAuthenticator{username: "ad-alice", password: "pw", role: auth.RoleUser}, api.Options{MFARequired: true})
	if code, body := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "ad-alice", "role": "user"}); code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	code, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "ad-alice", "password": "pw"})
	m := jsonMap(t, body)
	if code != http.StatusOK || m["mfa_enrollment_required"] != true {
		t.Fatalf("login: %d %v", code, m)
	}
	enroll := m["token"].(string)
	if code, _ := do(t, srv, http.MethodPost, "/api/me/tokens", enroll, map[string]any{"name": "x", "expires_in_days": 30}); code != http.StatusForbidden {
		t.Fatalf("an enrolment-only session minted a personal token: %d", code)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/me/tokens", enroll, nil); code != http.StatusForbidden {
		t.Fatalf("an enrolment-only session listed tokens: %d", code)
	}
	if code, _ := do(t, srv, http.MethodPost, "/api/me/ssh-keys", enroll, map[string]any{"name": "k", "public_key": skED25519Line(t)}); code != http.StatusForbidden {
		t.Fatalf("an enrolment-only session registered an SSH key: %d", code)
	}
	// It still does what it is for.
	if code, _ := do(t, srv, http.MethodGet, "/api/mfa", enroll, nil); code != http.StatusOK {
		t.Fatalf("an enrolment-only session cannot reach its enrolment: %d", code)
	}
}

// TestScimUpdatesAPersonTheProviderSpellsInCapitals: a provider sends the
// userName in its own capitals on every replace; the row keeps the one
// spelling, and the replace, a deactivation included, goes through; a real
// rename is still refused.
func TestScimUpdatesAPersonTheProviderSpellsInCapitals(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{ScimEnabled: true})
	scimTok := mintScimKey(t, srv, "idp")
	status, data := scimDo(t, srv, http.MethodPost, "/scim/v2/Users", scimTok, map[string]any{"userName": "Dana.Lee@Corp.example"})
	if status != http.StatusCreated {
		t.Fatalf("create: %d %s", status, data)
	}
	scimID := jsonMap(t, data)["id"].(string)
	status, data = scimDo(t, srv, http.MethodPut, "/scim/v2/Users/"+scimID, scimTok, map[string]any{"userName": "Dana.Lee@Corp.example", "active": false})
	if status != http.StatusOK {
		t.Fatalf("a replace under the provider's spelling: %d %s", status, data)
	}
	u, err := st.GetUserByUsername(t.Context(), "dana.lee@corp.example")
	if err != nil || u.Active {
		t.Fatalf("the deactivation did not take: %+v %v", u, err)
	}
	if status, _ := scimDo(t, srv, http.MethodPut, "/scim/v2/Users/"+scimID, scimTok, map[string]any{"userName": "someone.else@corp.example"}); status != http.StatusBadRequest {
		t.Fatalf("a rename was not refused: %d", status)
	}
}
