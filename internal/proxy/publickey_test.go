package proxy_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestAPersonSignsInWithTheirKey is PAMv2's Phase 12: with
// PAM_PROXY_PUBLICKEY_LOGIN a person signs in to the proxy with an SSH key
// they registered, passes the same gates as with their token, and reaches
// the target with the vaulted password injected; a key nobody registered,
// and the key of a person who has been deactivated, sign nobody in; and with
// the setting off the proxy takes the token alone, as before.
func TestAPersonSignsInWithTheirKey(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	ctx := context.Background()
	ada := &store.User{Username: "ada", Role: "admin", Active: true, TokenHash: auth.TokenHash("ada-token")}
	if err := st.CreateUser(ctx, ada); err != nil {
		t.Fatal(err)
	}
	newKey := func() ssh.Signer {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	mine, stranger := newKey(), newKey()
	if err := st.CreateSSHLoginKey(ctx, &store.SSHLoginKey{Username: "ada", Name: "laptop", Fingerprint: ssh.FingerprintSHA256(mine.PublicKey()),
		PublicKey: string(ssh.MarshalAuthorizedKey(mine.PublicKey()))}); err != nil {
		t.Fatal(err)
	}
	start := func(on bool) string {
		resolver, err := auth.NewResolver(st, proxyAPIKey, "")
		if err != nil {
			t.Fatal(err)
		}
		px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second, PublicKeyLogin: on})
		if err != nil {
			t.Fatal(err)
		}
		return serveProxy(t, px)
	}
	dialKey := func(addr string, key ssh.Signer) (*ssh.Client, error) {
		return ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User: upstreamUser + "@web-01", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
		})
	}

	on := start(true)
	client, err := dialKey(on, mine)
	if err != nil {
		t.Fatalf("a registered key: %v", err)
	}
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("whoami")
	_ = client.Close()
	if err != nil || string(out) != targetOutput {
		t.Fatalf("through the proxy with a key: %q %v", out, err)
	}
	if _, err := dialKey(on, stranger); err == nil {
		t.Fatal("a key nobody registered signed in")
	}
	// The token works beside the key.
	if c, err := dialProxy(t, on, upstreamUser+"@web-01", "ada-token"); err != nil {
		t.Fatalf("ada's token beside her key: %v", err)
	} else {
		_ = c.Close()
	}
	// Deactivated: her key signs nobody in.
	if err := st.UpdateUserActive(ctx, ada.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := dialKey(on, mine); err == nil {
		t.Fatal("a deactivated person's key signed in")
	}
	if err := st.UpdateUserActive(ctx, ada.ID, true); err != nil {
		t.Fatal(err)
	}
	// Off, as before: the key is not asked about at all.
	off := start(false)
	if _, err := dialKey(off, mine); err == nil {
		t.Fatal("a key signed in with public-key login off")
	}
	if c, err := dialProxy(t, off, upstreamUser+"@web-01", "ada-token"); err != nil {
		t.Fatalf("the token with public-key login off: %v", err)
	} else {
		_ = c.Close()
	}
}
