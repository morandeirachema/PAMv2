package api_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestASecondFactorRememberedForAWhile is PAMv2's Phase 12: with
// PAM_MFA_REMEMBER_MIN a sign-in that proved the second factor hands its
// browser a token, and within the window a sign-in by the same person that
// presents it is not asked for the factor again, on record as such; without
// the setting, nothing is remembered and the factor is asked every time.
func TestASecondFactorRememberedForAWhile(t *testing.T) {
	for _, window := range []time.Duration{0, time.Hour} {
		srv, st := newTestServerOpts(t, fakeAuthenticator{username: "ad-alice", password: "pw", role: auth.RoleUser}, api.Options{MFARememberWindow: window})
		ctx := context.Background()
		if code, body := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "ad-alice", "role": "user"}); code != http.StatusCreated {
			t.Fatalf("create: %d %s", code, body)
		}
		if err := st.UpsertMFAEnrollment(ctx, &store.MFAEnrollment{Username: "ad-alice", SecretEnc: "v2:unused", Confirmed: true}); err != nil {
			t.Fatal(err)
		}
		if err := st.ReplaceMFARecoveryCodes(ctx, "ad-alice", []string{auth.TokenHash("rc-one"), auth.TokenHash("rc-two")}); err != nil {
			t.Fatal(err)
		}
		login := func(otp, remember string) (int, map[string]any) {
			code, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "ad-alice", "password": "pw", "otp": otp, "mfa_remember": remember})
			return code, jsonMap(t, body)
		}
		code, out := login("rc-one", "")
		if code != http.StatusCreated {
			t.Fatalf("window %v: sign-in with the factor: %d %v", window, code, out)
		}
		token, _ := out["mfa_remember"].(string)
		if window == 0 {
			if token != "" {
				t.Fatal("a browser was remembered with the window off")
			}
			if code, _ := login("", "anything"); code != http.StatusUnauthorized {
				t.Fatalf("window off: the factor was not asked: %d", code)
			}
			continue
		}
		if token == "" {
			t.Fatal("no remember token with the window on")
		}
		if code, out := login("", token); code != http.StatusCreated {
			t.Fatalf("within the window: %d %v", code, out)
		}
		if code, _ := login("", "pamt_not-this-browser"); code != http.StatusUnauthorized {
			t.Fatalf("another browser skipped the factor: %d", code)
		}
		if n := auditContaining(t, st, "login", "mfa:remembered"); n != 1 {
			t.Fatalf("remembered sign-ins on record: %d", n)
		}
		// The token is this person's alone.
		if ok, _ := st.MFARemembered(ctx, "someone-else", auth.TokenHash(token), time.Now()); ok {
			t.Fatal("the token is another person's too")
		}
	}
}
