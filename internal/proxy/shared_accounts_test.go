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

// TestASharedAccountAtTheGateway is PAMv2's Phase 18 at the gateway: one
// account, vaulted once and attached to two targets whose sshds accept only
// its password, is injected at each for a person granted that target, and a
// person granted one of them cannot use it at the other. Then one rotation
// of the account, through either attachment, changes what both inject.
func TestASharedAccountAtTheGateway(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	v := mustVault(t)
	const first, second = "the-domain-password", "the-rotated-domain-password"
	targets := map[string]*store.Target{}
	for _, name := range []string{"app-1", "app-2"} {
		host, port := startUpstream(t, upstreamUser, first, targetOutput)
		tg := &store.Target{Name: name, Host: host, Port: port, OSType: "linux", Protocol: "ssh"}
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		targets[name] = tg
	}
	acct := &store.SharedAccount{Name: "corp-svc", Username: upstreamUser}
	if err := st.CreateSharedAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	enc, err := v.Encrypt(ctx, first, store.SharedAccountAAD(acct.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSharedAccountSecret(ctx, acct.ID, enc); err != nil {
		t.Fatal(err)
	}
	var attachments []*store.Credential
	for _, name := range []string{"app-1", "app-2"} {
		c, err := st.AttachSharedAccount(ctx, acct.ID, targets[name].ID)
		if err != nil {
			t.Fatal(err)
		}
		attachments = append(attachments, c)
	}
	signedIn := func(name string) string {
		t.Helper()
		token := name + "-session-token"
		if err := st.CreateSession(ctx, &store.Session{Username: name, Role: string(auth.RoleUser), TokenHash: auth.TokenHash(token), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		return token
	}
	pat, quinn := signedIn("pat"), signedIn("quinn")
	for name, who := range map[string]string{"app-1": "pat", "app-2": "quinn"} {
		if err := st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: targets[name].ID, SubjectType: "user", Subject: who}); err != nil {
			t.Fatal(err)
		}
	}
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveProxy(t, px)
	run := func(token, target string) error {
		t.Helper()
		c, err := dialProxy(t, addr, upstreamUser+"@"+target, token)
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
	if err := run(pat, "app-1"); err != nil {
		t.Fatalf("pat at the target granted to pat: %v", err)
	}
	if err := run(quinn, "app-2"); err != nil {
		t.Fatalf("quinn at the target granted to quinn: %v", err)
	}
	if err := run(pat, "app-2"); err == nil {
		t.Fatal("pat used the account at a target granted only to quinn")
	}

	// One rotation through app-1's attachment: both targets now accept only
	// the new password (fresh sshds where the old ones stood), and both
	// inject it.
	enc2, err := v.Encrypt(ctx, second, store.SecretAAD(attachments[0]))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RotateCredentialSecret(ctx, attachments[0].ID, enc2, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"app-1", "app-2"} {
		host, port := startUpstream(t, upstreamUser, second, targetOutput)
		moved := *targets[name]
		moved.Host, moved.Port = host, port
		if err := st.UpdateTarget(ctx, &moved); err != nil {
			t.Fatal(err)
		}
		if err := st.DeleteTargetHostKey(ctx, moved.ID); err != nil { // a new sshd is a new host key
			t.Fatal(err)
		}
	}
	if err := run(pat, "app-1"); err != nil {
		t.Fatalf("after one rotation, app-1: %v", err)
	}
	if err := run(quinn, "app-2"); err != nil {
		t.Fatalf("after one rotation, app-2: %v", err)
	}
}
