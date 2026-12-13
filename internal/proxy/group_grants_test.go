package proxy_test

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestAGroupOpensASession is PAMv2's Phase 16 at the gateway: a target granted
// to a group alone opens, with the vaulted password injected, for a person
// whose sign-in asserts the group, in any capitals, and for nobody else; a
// deny rule that names a group closes it to the group's members, the grant
// notwithstanding; and a deployment with no group grant decides as before.
func TestAGroupOpensASession(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	tg := seedTarget(t, st, v, host, port)
	ctx := context.Background()
	signedIn := func(name string, groups ...string) string {
		t.Helper()
		token := name + "-session-token"
		if err := st.CreateSession(ctx, &store.Session{Username: name, Role: string(auth.RoleUser), TokenHash: auth.TokenHash(token),
			ExpiresAt: time.Now().Add(time.Hour), Groups: auth.CanonicalGroups(groups)}); err != nil {
			t.Fatal(err)
		}
		return token
	}
	dana := signedIn("dana", "CN=DBAs,OU=Groups,DC=corp")
	erin := signedIn("erin", "CN=Sales,DC=corp")
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveProxy(t, px)
	run := func(token string) error {
		t.Helper()
		c, err := dialProxy(t, addr, upstreamUser+"@web-01", token)
		if err != nil {
			return err
		}
		defer c.Close()
		sess, err := c.NewSession()
		if err != nil {
			return err
		}
		out, err := sess.Output("whoami")
		if err == nil && string(out) != targetOutput {
			t.Fatalf("the target said %q", out)
		}
		return err
	}
	// No grant at all: the target is open to anyone who may connect, as before.
	if err := run(erin); err != nil {
		t.Fatalf("an ungated target, as before: %v", err)
	}
	if err := st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: tg.ID, SubjectType: store.GrantSubjectGroup, Subject: "cn=dbas,ou=groups,dc=corp"}); err != nil {
		t.Fatal(err)
	}
	if err := run(dana); err != nil {
		t.Fatalf("a member of the group: %v", err)
	}
	if err := run(erin); err == nil {
		t.Fatal("a person in another group opened a target granted to a group")
	}
	// A deny rule naming the group closes the target to its members.
	if err := st.UpdateTarget(ctx, func() *store.Target { t2 := *tg; t2.Labels = "env=prod"; return &t2 }()); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateLabelRule(ctx, &store.LabelRule{Selector: "env=prod", SubjectType: store.GrantSubjectGroup, Subject: "cn=dbas,ou=groups,dc=corp", Effect: store.GrantDeny}); err != nil {
		t.Fatal(err)
	}
	if err := run(dana); err == nil {
		t.Fatal("a deny rule naming the group did not close the target to its member")
	}
}
