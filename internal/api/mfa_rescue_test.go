package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestAnAdministratorRescuesALostSecondFactor is PAMv2's Phase 12: a person
// with a confirmed factor is asked for it as before; an administrator (never
// for themselves) issues a single-use rescue code; with it the person signs
// in once, their old factor is removed and the session can only enroll a new
// one; with four-eyes the code is made only when a second administrator, who
// neither asked nor is rescued, approves it, and is shown to them alone.
func TestAnAdministratorRescuesALostSecondFactor(t *testing.T) {
	for _, fourEyes := range []bool{false, true} {
		t.Run(fmt.Sprintf("four_eyes=%v", fourEyes), func(t *testing.T) {
			srv, st := newTestServerOpts(t, fakeAuthenticator{username: "ad-alice", password: "pw", role: auth.RoleUser}, api.Options{MFARescueFourEyes: fourEyes})
			ctx := context.Background()
			mkUser := func(name, role string) (int64, string) {
				t.Helper()
				code, body := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": name, "role": role})
				if code != http.StatusCreated {
					t.Fatalf("create %s: %d %s", name, code, body)
				}
				m := jsonMap(t, body)
				return int64(m["id"].(float64)), m["token"].(string)
			}
			aliceID, _ := mkUser("ad-alice", "user")
			annID, ann := mkUser("ann", "admin")
			_, bob := mkUser("bob", "admin")
			if err := st.UpsertMFAEnrollment(ctx, &store.MFAEnrollment{Username: "ad-alice", SecretEnc: "v2:unused", Confirmed: true}); err != nil {
				t.Fatal(err)
			}
			login := func(otp string) (int, map[string]any) {
				code, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "ad-alice", "password": "pw", "otp": otp})
				return code, jsonMap(t, body)
			}
			// As before: the factor is asked for, and a code that is not one is refused.
			if code, _ := login(""); code != http.StatusUnauthorized {
				t.Fatalf("no factor: %d", code)
			}
			if code, _ := login("rescue-NOTAREALCODE"); code != http.StatusUnauthorized {
				t.Fatalf("a made-up rescue code: %d", code)
			}
			// Nobody rescues themselves.
			if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/users/%d/mfa/rescue", annID), ann, nil); code != http.StatusForbidden {
				t.Fatalf("ann rescued ann: %d", code)
			}
			code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/users/%d/mfa/rescue", aliceID), ann, nil)
			if code != http.StatusCreated {
				t.Fatalf("issue: %d %s", code, body)
			}
			issued := jsonMap(t, body)
			rescueCode, _ := issued["code"].(string)
			if fourEyes {
				if rescueCode != "" {
					t.Fatal("a four-eyes rescue showed its code to the administrator who asked")
				}
				id := int64(issued["rescue"].(map[string]any)["id"].(float64))
				if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/mfa-rescues/%d/approve", id), ann, nil); code != http.StatusForbidden {
					t.Fatalf("ann approved ann's own request: %d", code)
				}
				code, body := do(t, srv, http.MethodPost, fmt.Sprintf("/api/mfa-rescues/%d/approve", id), bob, nil)
				if code != http.StatusOK {
					t.Fatalf("bob approves: %d %s", code, body)
				}
				rescueCode = jsonMap(t, body)["code"].(string)
				if code, _ := do(t, srv, http.MethodPost, fmt.Sprintf("/api/mfa-rescues/%d/approve", id), bob, nil); code != http.StatusConflict {
					t.Fatalf("approved twice: %d", code)
				}
			}
			if rescueCode == "" {
				t.Fatal("no rescue code")
			}
			code, out := login(rescueCode)
			if code != http.StatusOK || out["rescued"] != true || out["mfa_enrollment_required"] != true {
				t.Fatalf("sign-in with the rescue: %d %v", code, out)
			}
			if _, err := st.GetMFAEnrollment(ctx, "ad-alice"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the lost factor was not removed: %v", err)
			}
			// The session can only enroll a new factor.
			if code, _ := do(t, srv, http.MethodGet, "/api/targets", out["token"].(string), nil); code != http.StatusForbidden && code != http.StatusUnauthorized {
				t.Fatalf("an enroll-only session listed targets: %d", code)
			}
			// Single use.
			if err := st.UpsertMFAEnrollment(ctx, &store.MFAEnrollment{Username: "ad-alice", SecretEnc: "v2:unused", Confirmed: true}); err != nil {
				t.Fatal(err)
			}
			if code, _ := login(rescueCode); code != http.StatusUnauthorized {
				t.Fatalf("a rescue code worked twice: %d", code)
			}
			for _, action := range []string{"mfa.rescue_issued", "mfa.rescue_used"} {
				if n := auditContaining(t, st, action, "ad-alice"); n != 1 {
					t.Fatalf("%s rows: %d", action, n)
				}
			}
		})
	}
}
