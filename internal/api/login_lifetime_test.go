package api_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// TestALoginLivesAsTheDeploymentSays is PAMv2's Phase 12: a portal login
// lives PAM_LOGIN_TTL_HOURS, and without the setting the 12 hours it always
// had.
func TestALoginLivesAsTheDeploymentSays(t *testing.T) {
	for _, c := range []struct {
		ttl, want time.Duration
	}{{0, 12 * time.Hour}, {2 * time.Hour, 2 * time.Hour}} {
		srv, st := newTestServerOpts(t, fakeAuthenticator{username: "ad-alice", password: "pw", role: auth.RoleUser}, api.Options{LoginTTL: c.ttl})
		code, body := do(t, srv, http.MethodPost, "/api/login", "", map[string]any{"username": "ad-alice", "password": "pw"})
		if code != http.StatusCreated {
			t.Fatalf("login: %d %s", code, body)
		}
		sessions, err := st.ListSessions(context.Background())
		if err != nil || len(sessions) != 1 {
			t.Fatalf("sessions: %+v %v", sessions, err)
		}
		if got := sessions[0].ExpiresAt.Sub(sessions[0].CreatedAt); got < c.want-time.Minute || got > c.want+time.Minute {
			t.Fatalf("ttl %v: a login lives %v, want %v", c.ttl, got, c.want)
		}
	}
}
