package proxy_test

import (
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/fips/fipstest"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestTheGatewayTakesNoSHA1 (finding FY): a client that offers only a SHA-1
// key exchange, a SHA-1 MAC, or takes only a SHA-1 signature from the host key
// is refused at the SSH gateway, in either build. The same client with a SHA-2
// algorithm in that place signs in, so what refused it is the algorithm.
func TestTheGatewayTakesNoSHA1(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st, v := memstore.New(), mustVault(t)
	seedTarget(t, st, v, host, port)
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	// An RSA host key, as PAM_SSH_HOST_KEY may name: the one kind that can
	// sign with SHA-1. The key PAMv2 makes for itself is Ed25519.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: hostKey, RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveProxy(t, px)

	// dial signs in with exactly one algorithm of each kind.
	dial := func(kex, mac, hostSig string) error {
		c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
			Config:            ssh.Config{KeyExchanges: []string{kex}, Ciphers: []string{ssh.CipherAES256CTR}, MACs: []string{mac}},
			User:              upstreamUser + "@web-01",
			Auth:              []ssh.AuthMethod{ssh.Password(proxyAPIKey)},
			HostKeyAlgorithms: []string{hostSig},
			HostKeyCallback:   ssh.InsecureIgnoreHostKey(),
			Timeout:           5 * time.Second,
		})
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	const kex, mac, sig = ssh.KeyExchangeECDHP384, ssh.HMACSHA256, ssh.KeyAlgoRSASHA256
	if err := dial(kex, mac, sig); err != nil {
		t.Fatalf("a client with SHA-2 throughout: %v", err)
	}
	for _, c := range []struct{ name, kex, mac, sig string }{
		{"key exchange diffie-hellman-group14-sha1", ssh.InsecureKeyExchangeDH14SHA1, mac, sig},
		{"MAC hmac-sha1", kex, ssh.HMACSHA1, sig},
		{"MAC hmac-sha1-96", kex, ssh.InsecureHMACSHA196, sig},
		{"host key signature ssh-rsa", kex, mac, ssh.KeyAlgoRSA},
	} {
		if err := dial(c.kex, c.mac, c.sig); err == nil {
			t.Errorf("%s: signed in", c.name)
		} else if !strings.Contains(err.Error(), "no common algorithm") {
			t.Errorf("%s: refused for another reason: %v", c.name, err)
		}
	}
}

// TestATargetWithOnlySHA1IsStillReached: what the gateway refuses to a person
// it still speaks to a target that has nothing newer, in the standard build.
func TestATargetWithOnlySHA1IsStillReached(t *testing.T) {
	fipstest.Skip(t, "a SHA-1 key exchange and MAC")
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput, func(c *ssh.Config) {
		c.KeyExchanges = []string{ssh.InsecureKeyExchangeDH14SHA1}
		c.Ciphers = []string{ssh.CipherAES128CTR}
		c.MACs = []string{ssh.HMACSHA1}
	})
	st, v := memstore.New(), mustVault(t)
	seedTarget(t, st, v, host, port)
	client, err := dialProxy(t, startProxy(t, st, v, t.TempDir()), upstreamUser+"@web-01", proxyAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	out, err := sess.CombinedOutput("whoami")
	if err != nil || !strings.Contains(string(out), strings.TrimSpace(targetOutput)) {
		t.Fatalf("a target with SHA-1 only: %q %v", out, err)
	}
}
