package api_test

// login_session_one_test.go covers Phase 294: one portal login can be ended
// without ending all of a user's, and a signed-in person can see their own
// logins — where each came from — and end one.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv1/internal/auth"
	"github.com/morandeirachema/pamv1/internal/store"
)

// loginAs performs a real password login and returns the session token.
func loginAs(t *testing.T, srv *httptest.Server, username, userAgent string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/login",
		strings.NewReader(fmt.Sprintf(`{"username":%q,"password":"pw"}`, username)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("login %s: status %d body %s", username, resp.StatusCode, body)
	}
	token, _ := jsonMap(t, body)["token"].(string)
	if token == "" {
		t.Fatalf("login %s returned no token: %s", username, body)
	}
	return token
}

// twoPeople is a server where alice and bob can each log in with "pw".
func twoPeople(t *testing.T) (*httptest.Server, store.Store) {
	t.Helper()
	return newTestServerAuthn(t, multiUserAuthenticator{"alice": "pw", "bob": "pw"})
}

// myLogins returns the caller's own logins as the API lists them.
func myLogins(t *testing.T, srv *httptest.Server, token string) []map[string]any {
	t.Helper()
	code, body := do(t, srv, http.MethodGet, "/api/me/login-sessions", token, nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/me/login-sessions: status %d body %s", code, body)
	}
	return jsonArray(t, body)
}

// alive reports whether a session token still authenticates.
func alive(t *testing.T, srv *httptest.Server, token string) bool {
	t.Helper()
	code, _ := do(t, srv, http.MethodGet, "/api/me", token, nil)
	return code == http.StatusOK
}

// TestAPersonSeesTheirOwnLoginsAndWhereTheyCameFrom: two logins for alice from
// two browsers, one for bob. Alice sees exactly her two — each with the
// address and client it was made from, the one she is using marked — and
// nothing of bob's.
func TestAPersonSeesTheirOwnLoginsAndWhereTheyCameFrom(t *testing.T) {
	srv, _ := twoPeople(t)
	laptop := loginAs(t, srv, "alice", "Firefox/140 (laptop)")
	_ = loginAs(t, srv, "alice", "Safari/19 (phone)")
	_ = loginAs(t, srv, "bob", "Chrome/150 (bob)")

	logins := myLogins(t, srv, laptop)
	if len(logins) != 2 {
		t.Fatalf("alice sees %d logins, want her 2: %v", len(logins), logins)
	}
	// Newest first: the phone, then the laptop this request came from.
	if logins[0]["user_agent"] != "Safari/19 (phone)" || logins[0]["current"] != false {
		t.Fatalf("first login = %v, want the phone, not current", logins[0])
	}
	if logins[1]["user_agent"] != "Firefox/140 (laptop)" || logins[1]["current"] != true {
		t.Fatalf("second login = %v, want the laptop, current", logins[1])
	}
	for _, l := range logins {
		if l["remote"] != "127.0.0.1" {
			t.Fatalf("login %v did not record the address it came from", l)
		}
		if l["scope"] != "full" {
			t.Fatalf("login %v: scope %v, want full", l, l["scope"])
		}
		if _, leaked := l["username"]; leaked {
			t.Fatalf("the self view carries a username field: %v", l)
		}
	}
	for _, l := range logins {
		if strings.Contains(fmt.Sprint(l), "bob") {
			t.Fatalf("alice's view shows something of bob's: %v", l)
		}
	}
}

// TestAPersonEndsOneOfTheirOwnLoginsAndNobodyElses: from her laptop alice ends
// the phone login. The phone stops working, the laptop does not. Bob's login
// answers exactly as an id that does not exist, and is untouched.
func TestAPersonEndsOneOfTheirOwnLoginsAndNobodyElses(t *testing.T) {
	srv, st := twoPeople(t)
	laptop := loginAs(t, srv, "alice", "laptop")
	phone := loginAs(t, srv, "alice", "phone")
	bob := loginAs(t, srv, "bob", "bob")

	phoneID := int64(myLogins(t, srv, laptop)[0]["id"].(float64))
	bobID := int64(myLogins(t, srv, bob)[0]["id"].(float64))

	// Bob's login: 404, the same answer as an id nobody holds.
	code, body := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/me/login-sessions/%d", bobID), laptop, nil)
	if code != http.StatusNotFound {
		t.Fatalf("ending someone else's login: status %d body %s, want 404", code, body)
	}
	codeMissing, bodyMissing := do(t, srv, http.MethodDelete, "/api/me/login-sessions/987654321", laptop, nil)
	if codeMissing != code || string(bodyMissing) != string(body) {
		t.Fatalf("someone else's id (%d %s) is distinguishable from a missing one (%d %s)", code, body, codeMissing, bodyMissing)
	}
	if !alive(t, srv, bob) {
		t.Fatal("bob's login was ended by alice")
	}

	// Her own phone: gone, and only that.
	code, body = do(t, srv, http.MethodDelete, fmt.Sprintf("/api/me/login-sessions/%d", phoneID), laptop, nil)
	if code != http.StatusOK || jsonMap(t, body)["current"] != false {
		t.Fatalf("ending her phone login: status %d body %s", code, body)
	}
	if alive(t, srv, phone) {
		t.Fatal("the phone login still works after being ended")
	}
	if !alive(t, srv, laptop) {
		t.Fatal("ending the phone login ended the laptop too")
	}
	rows := auditRows(t, st, "session.revoked")
	if len(rows) != 1 || rows[0].Actor != "alice" ||
		rows[0].Detail != fmt.Sprintf("user:alice login:%d scope:full by:self", phoneID) {
		t.Fatalf("session.revoked rows = %+v", rows)
	}

	// Ending the login she is using is a logout, and the answer says so.
	laptopID := int64(myLogins(t, srv, laptop)[0]["id"].(float64))
	code, body = do(t, srv, http.MethodDelete, fmt.Sprintf("/api/me/login-sessions/%d", laptopID), laptop, nil)
	if code != http.StatusOK || jsonMap(t, body)["current"] != true {
		t.Fatalf("ending her current login: status %d body %s", code, body)
	}
	if alive(t, srv, laptop) {
		t.Fatal("the current login still works after being ended")
	}
}

// TestAnAdministratorEndsOneLogin: the administrator's route takes one login
// by id and leaves the user's others — the control that sat between "nothing"
// and "every login this user has".
func TestAnAdministratorEndsOneLogin(t *testing.T) {
	srv, st := twoPeople(t)
	laptop := loginAs(t, srv, "alice", "laptop")
	phone := loginAs(t, srv, "alice", "phone")
	phoneID := int64(myLogins(t, srv, laptop)[0]["id"].(float64))

	// The administrator's list now says where each login came from.
	code, body := do(t, srv, http.MethodGet, "/api/login-sessions", testAPIKey, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"user_agent":"phone"`) || !strings.Contains(string(body), `"remote":"127.0.0.1"`) {
		t.Fatalf("admin list: status %d body %s", code, body)
	}

	// Not without manage_users.
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/login-sessions/%d", phoneID), laptop, nil); code != http.StatusForbidden {
		t.Fatalf("a plain user on the admin route: status %d, want 403", code)
	}
	code, body = do(t, srv, http.MethodDelete, fmt.Sprintf("/api/login-sessions/%d", phoneID), testAPIKey, nil)
	if code != http.StatusOK || jsonMap(t, body)["username"] != "alice" {
		t.Fatalf("admin revoke: status %d body %s", code, body)
	}
	if alive(t, srv, phone) || !alive(t, srv, laptop) {
		t.Fatalf("after the admin ended the phone login: phone alive=%v laptop alive=%v", alive(t, srv, phone), alive(t, srv, laptop))
	}
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/login-sessions/%d", phoneID), testAPIKey, nil); code != http.StatusNotFound {
		t.Fatalf("second revoke of one id: status %d, want 404", code)
	}
	rows := auditRows(t, st, "session.revoked")
	if len(rows) != 1 || rows[0].Detail != fmt.Sprintf("user:alice login:%d scope:full", phoneID) {
		t.Fatalf("session.revoked rows = %+v", rows)
	}
}

// TestAnAPITokenHasNoLoginsToManage pins that the self view rests on the
// presented login and not on the caller's name. A local API-token user is
// created with the SAME name as a person who is logged in. The token holder
// asks for "their" logins and is told a token has none — a long-lived token
// cannot list a person's interactive logins, or end them.
func TestAnAPITokenHasNoLoginsToManage(t *testing.T) {
	srv, _ := twoPeople(t)
	laptop := loginAs(t, srv, "alice", "laptop")
	laptopID := int64(myLogins(t, srv, laptop)[0]["id"].(float64))
	apiToken := seedUser(t, srv, "alice", "user")

	if code, body := do(t, srv, http.MethodGet, "/api/me/login-sessions", apiToken, nil); code != http.StatusConflict {
		t.Fatalf("an API token listing logins: status %d body %s, want 409", code, body)
	}
	if code, body := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/me/login-sessions/%d", laptopID), apiToken, nil); code != http.StatusConflict {
		t.Fatalf("an API token ending a login: status %d body %s, want 409", code, body)
	}
	if !alive(t, srv, laptop) {
		t.Fatal("a same-named API token ended a person's login")
	}
	// The bootstrap key is not a login either.
	if code, _ := do(t, srv, http.MethodGet, "/api/me/login-sessions", testAPIKey, nil); code != http.StatusConflict {
		t.Fatalf("the bootstrap key listing logins: status %d, want 409", code)
	}
}

// TestAnEnrollmentSessionCannotManageLogins: a session that exists only to
// finish MFA setup does not get to inspect or end the account's real logins.
func TestAnEnrollmentSessionCannotManageLogins(t *testing.T) {
	srv, st := twoPeople(t)
	laptop := loginAs(t, srv, "alice", "laptop")
	const enrollToken = "enroll-only-token-for-alice"
	if err := st.CreateSession(context.Background(), &store.Session{
		Username: "alice", Role: "user", Scope: auth.SessionScopeEnroll,
		TokenHash: auth.TokenHash(enrollToken), ExpiresAt: time.Now().Add(time.Hour).UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if code, body := do(t, srv, http.MethodGet, "/api/me/login-sessions", enrollToken, nil); code != http.StatusForbidden {
		t.Fatalf("an enrollment session listing logins: status %d body %s, want 403", code, body)
	}
	laptopID := int64(myLogins(t, srv, laptop)[1]["id"].(float64))
	if code, _ := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/me/login-sessions/%d", laptopID), enrollToken, nil); code != http.StatusForbidden {
		t.Fatalf("an enrollment session ending a login: status %d, want 403", code)
	}
	if !alive(t, srv, laptop) {
		t.Fatal("an enrollment session ended a real login")
	}
}

// TestAUserAgentIsStoredSafeAndBounded: the header is client-supplied text
// that people will read in a list. What HTTP lets through — a tab, bytes
// outside ASCII, any length — does not reach the row. (An escape character
// cannot be sent in a header at all; cleanUserAgent is tested on one directly.)
func TestAUserAgentIsStoredSafeAndBounded(t *testing.T) {
	srv, _ := twoPeople(t)
	token := loginAs(t, srv, "alice", "odd\ttab caf\u00e9 "+strings.Repeat("A", 500))
	ua, _ := myLogins(t, srv, token)[0]["user_agent"].(string)
	if !strings.HasPrefix(ua, "oddtab caf AAAA") {
		t.Fatalf("stored User-Agent = %q, want the tab and the non-ASCII byte dropped", ua)
	}
	if len(ua) != 200 {
		t.Fatalf("stored User-Agent is %d bytes, want exactly the 200-byte bound", len(ua))
	}
}

// rankedAuthenticator signs "boss" in as an administrator and everyone else
// in its map as a user.
type rankedAuthenticator map[string]string

func (m rankedAuthenticator) Authenticate(_ context.Context, u, p string) (*auth.Principal, error) {
	if pw, ok := m[u]; ok && pw == p {
		role := auth.RoleUser
		if u == "boss" {
			role = auth.RoleAdmin
		}
		return &auth.Principal{Name: u, Role: role}, nil
	}
	return nil, auth.ErrUnauthorized
}

// TestADelegatedUserAdminCannotEndAGreaterIdentitysLogins is Phase 290's
// rule on the login routes (Phase 308). A delegated user-admin — a profile
// with manage_users and not much else — could not lock, demote or delete an
// administrator, and could still end every one of their logins (and cut
// their live target sessions) through POST /api/login-sessions/revoke, or
// one of them through Phase 294's DELETE /api/login-sessions/{id}. Both now
// ask what mayManageUser asks: does the caller hold every capability the
// login carries? A delegate that does may still end it.
func TestADelegatedUserAdminCannotEndAGreaterIdentitysLogins(t *testing.T) {
	srv, st := newTestServerAuthn(t, rankedAuthenticator{"boss": "pw", "pat": "pw"})
	for name, caps := range map[string][]string{
		"helpdesk": {"manage_users"},
		"deskplus": {"manage_users", "read_inventory", "connect"},
	} {
		if code, d := do(t, srv, http.MethodPost, "/api/profiles", testAPIKey, map[string]any{"name": name, "capabilities": caps}); code != http.StatusCreated {
			t.Fatalf("create profile %s: %d %s", name, code, d)
		}
	}
	mint := func(username, role string) string {
		t.Helper()
		code, d := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": username, "role": role})
		if code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", username, code, d)
		}
		return jsonMap(t, d)["token"].(string)
	}
	hd, dp := mint("hd", "helpdesk"), mint("dp", "deskplus")
	boss := loginAs(t, srv, "boss", "Firefox")
	pat := loginAs(t, srv, "pat", "Firefox")
	loginID := func(username string) int64 {
		t.Helper()
		sessions, err := st.ListSessions(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range sessions {
			if s.Username == username {
				return s.ID
			}
		}
		t.Fatalf("no login for %s", username)
		return 0
	}

	// Above both delegates: an administrator's login.
	for _, caller := range []string{hd, dp} {
		if code, d := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/login-sessions/%d", loginID("boss")), caller, nil); code != http.StatusForbidden {
			t.Fatalf("a delegate ending an administrator's login: %d %s, want 403", code, d)
		}
		if code, d := do(t, srv, http.MethodPost, "/api/login-sessions/revoke", caller, map[string]any{"username": "boss"}); code != http.StatusForbidden {
			t.Fatalf("a delegate ending all of an administrator's logins: %d %s, want 403", code, d)
		}
	}
	if !alive(t, srv, boss) {
		t.Fatal("the administrator's login was ended by a refused request")
	}
	auditHas(t, st, "authz.denied", "user:boss reason:revoke-beyond-caps")

	// A user's login is above the delegate that cannot connect…
	if code, d := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/login-sessions/%d", loginID("pat")), hd, nil); code != http.StatusForbidden {
		t.Fatalf("helpdesk ending a user's login: %d %s, want 403", code, d)
	}
	// …and within reach of the one that holds what a user holds.
	if code, d := do(t, srv, http.MethodDelete, fmt.Sprintf("/api/login-sessions/%d", loginID("pat")), dp, nil); code != http.StatusOK {
		t.Fatalf("deskplus ending a user's login: %d %s", code, d)
	}
	if alive(t, srv, pat) {
		t.Fatal("the user's login survived its revocation")
	}
	// A built-in administrator may end anybody's.
	if code, d := do(t, srv, http.MethodPost, "/api/login-sessions/revoke", testAPIKey, map[string]any{"username": "boss"}); code != http.StatusOK {
		t.Fatalf("the administrator ending another administrator's logins: %d %s", code, d)
	}
	if alive(t, srv, boss) {
		t.Fatal("the administrator's login survived its revocation")
	}
}

// TestADelegateCannotCutOffAnIdentityItCannotJudge closes the gap Phase 308
// left in its own fix (Phase 310). The bulk route also kills the username's
// live target sessions — and a directory user who connected straight through
// the SSH proxy has no login row and no local account, so there was nothing
// to compare the delegate's capabilities with, and the check allowed it: a
// delegated user-admin could cut off a directory administrator's live
// sessions. With nothing to judge, only a built-in administrator may, as
// mayManageUser already rules for a role that no longer resolves.
func TestADelegateCannotCutOffAnIdentityItCannotJudge(t *testing.T) {
	srv, st := newTestServerAuthn(t, rankedAuthenticator{"boss": "pw"})
	if code, d := do(t, srv, http.MethodPost, "/api/profiles", testAPIKey, map[string]any{"name": "helpdesk", "capabilities": []string{"manage_users", "read_inventory", "connect"}}); code != http.StatusCreated {
		t.Fatalf("create profile: %d %s", code, d)
	}
	code, d := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "hd", "role": "helpdesk"})
	if code != http.StatusCreated {
		t.Fatalf("create hd: %d %s", code, d)
	}
	hd := jsonMap(t, d)["token"].(string)

	// "dir-admin" exists only in the directory: no login row, no user row.
	if code, d := do(t, srv, http.MethodPost, "/api/login-sessions/revoke", hd, map[string]any{"username": "dir-admin"}); code != http.StatusForbidden {
		t.Fatalf("a delegate cutting off an identity it cannot judge: %d %s, want 403", code, d)
	}
	auditHas(t, st, "authz.denied", "user:dir-admin reason:revoke-beyond-caps")
	if code, d := do(t, srv, http.MethodPost, "/api/login-sessions/revoke", testAPIKey, map[string]any{"username": "dir-admin"}); code != http.StatusOK {
		t.Fatalf("a built-in administrator: %d %s", code, d)
	}
}
