package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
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

// TestSignInDepthForAPersonOfTheDirectory: who signs in with a password and a
// second factor is mostly a directory's person, with no users row, and the
// remembered browser and the rescue are for them too. Both were tied to a
// row and did nothing for them.
func TestSignInDepthForAPersonOfTheDirectory(t *testing.T) {
	srv, st := newTestServerOpts(t, fakeAuthenticator{username: "ad-alice", password: "pw", role: auth.RoleUser}, api.Options{MFARememberWindow: time.Hour})
	ctx := context.Background()
	if err := st.UpsertMFAEnrollment(ctx, &store.MFAEnrollment{Username: "ad-alice", SecretEnc: "v2:unused", Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceMFARecoveryCodes(ctx, "ad-alice", []string{auth.TokenHash("rc-one")}); err != nil {
		t.Fatal(err)
	}
	login := func(otp, remember string) (int, map[string]any) {
		code, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "ad-alice", "password": "pw", "otp": otp, "mfa_remember": remember})
		return code, jsonMap(t, body)
	}
	code, out := login("rc-one", "")
	remember, _ := out["mfa_remember"].(string)
	if code != http.StatusCreated || remember == "" {
		t.Fatalf("a directory person's browser was not remembered: %d %v", code, out)
	}
	if code, out := login("", remember); code != http.StatusCreated {
		t.Fatalf("their remembered browser: %d %v", code, out)
	}
	// A rescue, by name: there is no row to number.
	if code, _ := do(t, srv, http.MethodPost, "/api/mfa-rescues", testAPIKey, map[string]any{"username": "nobody-here"}); code != http.StatusNotFound {
		t.Fatalf("a rescue for a name nobody has: %d", code)
	}
	code, body := do(t, srv, http.MethodPost, "/api/mfa-rescues", testAPIKey, map[string]any{"username": "AD-Alice"})
	if code != http.StatusCreated {
		t.Fatalf("a rescue by name: %d %s", code, body)
	}
	rescue, _ := jsonMap(t, body)["code"].(string)
	if code, out := login(rescue, ""); code != http.StatusOK || out["rescued"] != true {
		t.Fatalf("sign-in with the rescue: %d %v", code, out)
	}
	if _, err := st.GetMFAEnrollment(ctx, "ad-alice"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the lost factor was not removed: %v", err)
	}
	// The browser remembered for the lost factor is forgotten with it.
	if ok, _ := st.MFARemembered(ctx, "ad-alice", auth.TokenHash(remember), time.Now()); ok {
		t.Fatal("a browser is still remembered for a factor that is gone")
	}
}

// TestALockedPersonKeepsTheirRescue: a locked person gets no session, and the
// attempt neither spends their rescue code nor removes their factors.
func TestALockedPersonKeepsTheirRescue(t *testing.T) {
	srv, st := newTestServerOpts(t, fakeAuthenticator{username: "ad-alice", password: "pw", role: auth.RoleUser}, api.Options{})
	ctx := context.Background()
	aliceID, _ := seedUserWithID(t, srv, "ad-alice", "user")
	if err := st.UpsertMFAEnrollment(ctx, &store.MFAEnrollment{Username: "ad-alice", SecretEnc: "v2:unused", Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/users/%d/mfa/rescue", aliceID), testAPIKey, nil)
	if code != http.StatusCreated {
		t.Fatalf("issue: %d %s", code, body)
	}
	rescue := jsonMap(t, body)["code"].(string)
	lock := fmt.Sprintf("/api/users/%d/lock", aliceID)
	if code, d := do(t, srv, http.MethodPost, lock, testAPIKey, map[string]any{"reason": "under review"}); code != http.StatusOK {
		t.Fatalf("lock: %d %s", code, d)
	}
	login := func() (int, map[string]any) {
		code, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "ad-alice", "password": "pw", "otp": rescue})
		return code, jsonMap(t, body)
	}
	if code, out := login(); code == http.StatusOK || code == http.StatusCreated {
		t.Fatalf("a locked person signed in with a rescue: %d %v", code, out)
	}
	if _, err := st.GetMFAEnrollment(ctx, "ad-alice"); err != nil {
		t.Fatalf("the refused attempt removed the factor: %v", err)
	}
	if code, d := do(t, srv, http.MethodDelete, lock, testAPIKey, nil); code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("unlock: %d %s", code, d)
	}
	if code, out := login(); code != http.StatusOK || out["rescued"] != true {
		t.Fatalf("the code was spent by the refused attempt: %d %v", code, out)
	}
}

// TestRevokingSignInsEndsWhatStands: revoking a person's sign-ins cuts them
// off entirely, the personal tokens they minted and the browsers remembered
// for their second factor included.
func TestRevokingSignInsEndsWhatStands(t *testing.T) {
	srv, st := newTestServerStore(t)
	ctx := context.Background()
	_, pat := seedUserWithID(t, srv, "pat", "user")
	code, body := do(t, srv, http.MethodPost, "/api/me/tokens", pat, map[string]any{"name": "ci", "expires_in_days": 30})
	if code != http.StatusCreated {
		t.Fatalf("mint: %d %s", code, body)
	}
	personal := jsonMap(t, body)["token"].(string)
	if code, _ := do(t, srv, http.MethodGet, "/api/targets", personal, nil); code != http.StatusOK {
		t.Fatalf("the personal token before: %d", code)
	}
	if err := st.RememberMFA(ctx, "pat", auth.TokenHash("browser"), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	code, body = do(t, srv, http.MethodPost, "/api/login-sessions/revoke", testAPIKey, map[string]any{"username": "Pat"})
	m := jsonMap(t, body)
	if code != http.StatusOK || m["tokens_revoked"] != float64(1) || m["remembered_forgotten"] != float64(1) {
		t.Fatalf("revoke: %d %v", code, m)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/targets", personal, nil); code != http.StatusUnauthorized {
		t.Fatalf("a personal token outlived the revocation: %d", code)
	}
	if ok, _ := st.MFARemembered(ctx, "pat", auth.TokenHash("browser"), time.Now()); ok {
		t.Fatal("a remembered browser outlived the revocation")
	}
	auditHas(t, st, "token.revoke", "reason:login-revoked")
}

// TestTheRankingListsWhoWasMissing: a person of a directory with no local row
// is ranked while they are signed in, by the roles of the sign-in, and what a
// grant to the agent role gives every agent is a row of its own, since an
// agent no grant names reaches it too.
func TestTheRankingListsWhoWasMissing(t *testing.T) {
	srv, st := newTestServerOpts(t, fakeAuthenticator{username: "ad-alice", password: "pw", role: auth.RoleUser}, api.Options{})
	ctx := context.Background()
	tg := &store.Target{Name: "web-01", Host: "10.0.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	for _, g := range []store.TargetGrant{
		{TargetID: tg.ID, SubjectType: "role", Subject: "agent"},
		{TargetID: tg.ID, SubjectType: "user", Subject: "ad-alice"},
	} {
		if err := st.CreateTargetGrant(ctx, &g); err != nil {
			t.Fatal(err)
		}
	}
	rows := func() map[string]map[string]any {
		code, body := do(t, srv, http.MethodGet, "/api/access/ranking", testAPIKey, nil)
		if code != http.StatusOK {
			t.Fatalf("ranking: %d %s", code, body)
		}
		out := map[string]map[string]any{}
		for _, x := range jsonMap(t, body)["subjects"].([]any) {
			m := x.(map[string]any)
			out[fmt.Sprintf("%s/%s", m["kind"], m["name"])] = m
		}
		return out
	}
	before := rows()
	if _, listed := before["person/ad-alice"]; listed {
		t.Fatal("a directory person nobody has seen sign in is listed")
	}
	every := before["agent/(every agent)"]
	if every == nil || every["every_agent"] != true || every["targets"].(float64) != 1 {
		t.Fatalf("what the agent role gives every agent: %v", before)
	}
	if code, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "ad-alice", "password": "pw"}); code != http.StatusCreated {
		t.Fatalf("login: %d %s", code, body)
	}
	alice := rows()["person/ad-alice"]
	if alice == nil || alice["directory"] != true || alice["targets"].(float64) != 1 {
		t.Fatalf("the directory person signed in: %v", alice)
	}
}

// TestAnAdministratorSeesAndEndsAPersonsKey: a key a person signs in to the
// proxy with is a standing way in, and an administrator can see whose there
// are and remove one.
func TestAnAdministratorSeesAndEndsAPersonsKey(t *testing.T) {
	srv, st := newTestServerStore(t)
	_, pat := seedUserWithID(t, srv, "pat", "user")
	if code, body := do(t, srv, http.MethodPost, "/api/me/ssh-keys", pat, map[string]any{"name": "laptop", "public_key": skED25519Line(t)}); code != http.StatusCreated {
		t.Fatalf("add: %d %s", code, body)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/ssh-keys", pat, nil); code != http.StatusForbidden {
		t.Fatalf("a user read everyone's keys: %d", code)
	}
	code, body := do(t, srv, http.MethodGet, "/api/ssh-keys", testAPIKey, nil)
	var keys []store.SSHLoginKey
	if err := json.Unmarshal(body, &keys); code != http.StatusOK || err != nil || len(keys) != 1 || keys[0].Username != "pat" {
		t.Fatalf("everyone's keys: %d %s", code, body)
	}
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/ssh-keys/%d", keys[0].ID+99), testAPIKey, nil); code != http.StatusNotFound {
		t.Fatalf("a key that is not there: %d", code)
	}
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/ssh-keys/%d", keys[0].ID), testAPIKey, nil); code != http.StatusNoContent {
		t.Fatalf("remove: %d", code)
	}
	if left, _ := st.ListSSHLoginKeys(context.Background(), "pat"); len(left) != 0 {
		t.Fatalf("the key is still there: %+v", left)
	}
	auditHas(t, st, "ssh_key.remove", "by:administrator")
}

// The fixes of the audit of 2026-12-12, each proven here to fail without it.

// TestARotationEndsWhatTheOldTokenMade: a rotation is for a token that may
// be in the wrong hands, and whoever held it could have minted a personal
// token or registered a key for the SSH proxy, each of which signs the person
// in without it. Both end with the rotation, on record.
func TestARotationEndsWhatTheOldTokenMade(t *testing.T) {
	srv, st := newTestServerStore(t)
	id, pat := seedUserWithID(t, srv, "pat", "user")
	code, body := do(t, srv, http.MethodPost, "/api/me/tokens", pat, map[string]any{"name": "ci", "expires_in_days": 30})
	if code != http.StatusCreated {
		t.Fatalf("mint: %d %s", code, body)
	}
	personal := jsonMap(t, body)["token"].(string)
	if code, body := do(t, srv, http.MethodPost, "/api/me/ssh-keys", pat, map[string]any{"name": "laptop", "public_key": skED25519Line(t)}); code != http.StatusCreated {
		t.Fatalf("add a key: %d %s", code, body)
	}
	if code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/users/%d/token", id), testAPIKey, nil); code != http.StatusOK {
		t.Fatalf("rotate: %d %s", code, body)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/targets", pat, nil); code != http.StatusUnauthorized {
		t.Fatalf("the old token after its rotation: %d", code)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/targets", personal, nil); code != http.StatusUnauthorized {
		t.Fatalf("a personal token outlived the rotation of the token that made it: %d", code)
	}
	if left, _ := st.ListSSHLoginKeys(context.Background(), "pat"); len(left) != 0 {
		t.Fatalf("a key for the SSH proxy outlived the rotation: %+v", left)
	}
	auditHas(t, st, "token.revoke", "reason:token-rotated")
	auditHas(t, st, "ssh_key.remove", "reason:token-rotated")
}

// TestRevokingSignInsEndsAPersonsKeys: revoking a person's sign-ins cuts
// them off entirely, and a key registered for the SSH proxy is a sign-in
// too. Somebody else's key stays.
func TestRevokingSignInsEndsAPersonsKeys(t *testing.T) {
	srv, st := newTestServerStore(t)
	ctx := context.Background()
	_, pat := seedUserWithID(t, srv, "pat", "user")
	_, sam := seedUserWithID(t, srv, "sam", "user")
	if code, body := do(t, srv, http.MethodPost, "/api/me/ssh-keys", pat, map[string]any{"name": "laptop", "public_key": skED25519Line(t)}); code != http.StatusCreated {
		t.Fatalf("add pat's key: %d %s", code, body)
	}
	if code, body := do(t, srv, http.MethodPost, "/api/me/ssh-keys", sam, map[string]any{"name": "laptop", "public_key": skED25519Line(t)}); code != http.StatusCreated {
		t.Fatalf("add sam's key: %d %s", code, body)
	}
	code, body := do(t, srv, http.MethodPost, "/api/login-sessions/revoke", testAPIKey, map[string]any{"username": "Pat"})
	m := jsonMap(t, body)
	if code != http.StatusOK || m["ssh_keys_removed"] != float64(1) {
		t.Fatalf("revoke: %d %v", code, m)
	}
	if left, _ := st.ListSSHLoginKeys(ctx, "pat"); len(left) != 0 {
		t.Fatalf("a key for the SSH proxy outlived the revocation: %+v", left)
	}
	if left, _ := st.ListSSHLoginKeys(ctx, "sam"); len(left) != 1 {
		t.Fatalf("somebody else's key went with it: %+v", left)
	}
	auditHas(t, st, "ssh_key.remove", "reason:login-revoked")
}
