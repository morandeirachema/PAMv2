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

// TestACertificateSignInOpensNoSession (PAMv2's Phase 19): a sign-in by
// client certificate is held to that certificate at every use, and the SSH
// proxy cannot see one: its token opens no session there, while the same
// person's ordinary sign-in does.
func TestACertificateSignInOpensNoSession(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	ctx := context.Background()
	for token, cert := range map[string]string{"by-certificate": "9f0c" + "00000000000000000000000000000000000000000000000000000000000", "by-password": ""} {
		if err := st.CreateSession(ctx, &store.Session{Username: "dana", Role: string(auth.RoleUser), TokenHash: auth.TokenHash(token),
			ExpiresAt: time.Now().Add(time.Hour), CertSHA256: cert}); err != nil {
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
	if c, err := dialProxy(t, addr, upstreamUser+"@web-01", "by-certificate"); err == nil {
		c.Close()
		t.Fatal("a certificate sign-in's token opened a session at the SSH proxy")
	}
	c, err := dialProxy(t, addr, upstreamUser+"@web-01", "by-password")
	if err != nil {
		t.Fatalf("the same person's ordinary sign-in: %v", err)
	}
	c.Close()
}
