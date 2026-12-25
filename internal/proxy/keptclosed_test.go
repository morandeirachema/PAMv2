package proxy_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestATargetAGrantClosedStaysClosed is finding FZ at the SSH gateway: ada
// holds the only grant on a target, PAMv2 removes that grant by itself, and
// bob, who never held one, must still be refused. Until v0.4.5 bob got the
// session, as root, with the vaulted password.
func TestATargetAGrantClosedStaysClosed(t *testing.T) {
	for name, remove := range map[string]func(context.Context, *testing.T, store.Store, *store.Target, func() (string, bool)){
		"the grant expires and is swept": func(ctx context.Context, t *testing.T, st store.Store, tg *store.Target, bob func() (string, bool)) {
			end := time.Now().Add(-time.Second)
			mustNil(t, st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: tg.ID, SubjectType: "user", Subject: "ada", ExpiresAt: &end}))
			if out, ok := bob(); ok {
				t.Fatalf("bob got in on an expired grant not yet swept: %s", out)
			}
			gs, _, err := st.SweepExpiredGrants(ctx, time.Now())
			mustNil(t, err)
			if len(gs) != 1 {
				t.Fatalf("the sweep removed %d grants, want 1", len(gs))
			}
		},
		"the credential it is scoped to is deleted": func(ctx context.Context, t *testing.T, st store.Store, tg *store.Target, bob func() (string, bool)) {
			c := &store.Credential{TargetID: tg.ID, Username: "ada", SecretType: "password", SecretEnc: "v2:x"}
			mustNil(t, st.CreateCredential(ctx, c))
			mustNil(t, st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: tg.ID, SubjectType: "user", Subject: "ada", CredentialID: &c.ID}))
			if out, ok := bob(); ok {
				t.Fatalf("bob got in while ada's grant closed the target: %s", out)
			}
			mustNil(t, st.DeleteCredential(ctx, c.ID))
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
			st, v := memstore.New(), mustVault(t)
			tg := seedTarget(t, st, v, host, port)
			mustNil(t, st.CreateUser(ctx, &store.User{Username: "bob", Role: "user", Active: true, TokenHash: auth.TokenHash("bob-token-0123456789")}))
			addr := startProxy(t, st, v, t.TempDir())
			bob := func() (string, bool) {
				c, err := dialProxy(t, addr, upstreamUser+"@web-01", "bob-token-0123456789")
				if err != nil {
					return err.Error(), false
				}
				defer c.Close()
				s, err := c.NewSession()
				if err != nil {
					return err.Error(), false
				}
				defer s.Close()
				out, err := s.CombinedOutput("whoami")
				return string(out), err == nil
			}
			// The control: nothing closes the target yet, so bob gets in. What
			// follows is then refused for want of a grant and nothing else.
			if out, ok := bob(); !ok || !strings.Contains(out, strings.TrimSpace(targetOutput)) {
				t.Fatalf("control: an open target must admit bob: %s", out)
			}
			remove(ctx, t, st, tg, bob)
			if out, ok := bob(); ok {
				t.Fatalf("bob, who holds no grant, got a session: %s", out)
			}
			// An administrator opens it on purpose, and only then is it open.
			mustNil(t, st.SetTargetRequireGrant(ctx, tg.ID, false))
			if out, ok := bob(); !ok {
				t.Fatalf("a target an administrator opened must admit bob: %s", out)
			}
		})
	}
}

func mustNil(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
