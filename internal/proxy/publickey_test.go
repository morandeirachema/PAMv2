package proxy_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"strings"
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

// TestKeySignInIsThrottledAndTakesNoSHA1 is the audit of 2026-12-10: the key
// path had no throttle, where the password path has one, and the library's
// default still takes an "ssh-rsa" signature, which is RSA over SHA-1.
func TestKeySignInIsThrottledAndTakesNoSHA1(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	ctx := context.Background()
	if err := st.CreateUser(ctx, &store.User{Username: "ada", Role: "admin", Active: true, TokenHash: auth.TokenHash("ada-token")}); err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mine, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	_, strangerKey, _ := ed25519.GenerateKey(rand.Reader)
	stranger, _ := ssh.NewSignerFromKey(strangerKey)
	if err := st.CreateSSHLoginKey(ctx, &store.SSHLoginKey{Username: "ada", Name: "laptop", Fingerprint: ssh.FingerprintSHA256(mine.PublicKey()),
		PublicKey: string(ssh.MarshalAuthorizedKey(mine.PublicKey()))}); err != nil {
		t.Fatal(err)
	}
	start := func(rate int) string {
		resolver, err := auth.NewResolver(st, proxyAPIKey, "")
		if err != nil {
			t.Fatal(err)
		}
		px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second, PublicKeyLogin: true, AuthRatePerMin: rate})
		if err != nil {
			t.Fatal(err)
		}
		return serveProxy(t, px)
	}
	dialKey := func(addr string, key ssh.Signer) error {
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User: upstreamUser + "@web-01", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
		})
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	// An RSA key signs in with SHA-2, and not with SHA-1.
	open := start(0)
	if err := dialKey(open, mine); err != nil {
		t.Fatalf("an RSA key with rsa-sha2: %v", err)
	}
	sha1Only, err := ssh.NewSignerWithAlgorithms(mine.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	if err := dialKey(open, sha1Only); err == nil {
		t.Fatal("an ssh-rsa (SHA-1) signature signed in")
	}
	// Two keys nobody registered use up the window: the registered key is
	// then refused from that address too, until the window ends.
	throttled := start(2)
	for i := 0; i < 2; i++ {
		if err := dialKey(throttled, stranger); err == nil {
			t.Fatal("a key nobody registered signed in")
		}
	}
	if err := dialKey(throttled, mine); err == nil {
		t.Fatal("the key path is not throttled")
	}
}

// offeredOnly is a client that knows a public key and not its private half:
// it can offer the key, and it cannot sign with it.
type offeredOnly struct{ pub ssh.PublicKey }

func (o offeredOnly) PublicKey() ssh.PublicKey { return o.pub }
func (o offeredOnly) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, errors.New("no private key")
}

// TestAnOfferedKeyCountsBeforeItSigns is the audit of 2026-12-12. A public
// key is not a secret, and the proxy is asked whether it would take a key
// before the client signs anything. The throttle counted only the keys nobody
// registered, so whoever knew one registered key could ask without end, each
// time a read of the store and a principal stashed, and never be counted.
// Every offer counts now, as every password does.
func TestAnOfferedKeyCountsBeforeItSigns(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	ctx := context.Background()
	if err := st.CreateUser(ctx, &store.User{Username: "ada", Role: "admin", Active: true, TokenHash: auth.TokenHash("ada-token")}); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	mine, _ := ssh.NewSignerFromKey(priv)
	if err := st.CreateSSHLoginKey(ctx, &store.SSHLoginKey{Username: "ada", Name: "laptop", Fingerprint: ssh.FingerprintSHA256(mine.PublicKey()),
		PublicKey: string(ssh.MarshalAuthorizedKey(mine.PublicKey()))}); err != nil {
		t.Fatal(err)
	}
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second, PublicKeyLogin: true, AuthRatePerMin: 2})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveProxy(t, px)
	dial := func(key ssh.Signer) error {
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User: upstreamUser + "@web-01", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
		})
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	// Two offers of ada's key by someone who cannot sign with it.
	for i := 0; i < 2; i++ {
		if err := dial(offeredOnly{mine.PublicKey()}); err == nil {
			t.Fatal("a key was taken without a signature")
		}
	}
	// The window is used up: the third attempt from that address is refused,
	// whoever makes it.
	if err := dial(mine); err == nil {
		t.Fatal("an offered key was not counted: the address was never throttled")
	}
}

// TestAnExpiredKeySignsNobodyIn is finding EE (PAMv2's Phase 14): a key
// registered with a token that expires carries that expiry, and after it the
// proxy refuses the key, on record; a key with an expiry still ahead, and one
// registered before keys had expiries (none), sign in as before.
func TestAnExpiredKeySignsNobodyIn(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	ctx := context.Background()
	if err := st.CreateUser(ctx, &store.User{Username: "ada", Role: "admin", Active: true, TokenHash: auth.TokenHash("ada-token")}); err != nil {
		t.Fatal(err)
	}
	register := func(name string, expires *time.Time) ssh.Signer {
		t.Helper()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.CreateSSHLoginKey(ctx, &store.SSHLoginKey{Username: "ada", Name: name, Fingerprint: ssh.FingerprintSHA256(s.PublicKey()),
			PublicKey: string(ssh.MarshalAuthorizedKey(s.PublicKey())), ExpiresAt: expires}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	past, future := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	expired, current, before := register("expired", &past), register("current", &future), register("before", nil)
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second, PublicKeyLogin: true})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveProxy(t, px)
	dial := func(key ssh.Signer) error {
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: upstreamUser + "@web-01", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	if err := dial(expired); err == nil {
		t.Fatal("an expired key signed in")
	}
	for name, key := range map[string]ssh.Signer{"a key whose expiry is ahead": current, "a key registered before expiries": before} {
		if err := dial(key); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	evs, _ := st.ListAudit(ctx, 100)
	found := false
	for _, ev := range evs {
		if ev.Action == "proxy.auth_failed" && ev.Actor == "ada" && containsAll(ev.Detail, "method:publickey", "reason:key-expired", ssh.FingerprintSHA256(expired.PublicKey())) {
			found = true
		}
	}
	if !found {
		t.Fatal("the expired key's refusal is not on record")
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
