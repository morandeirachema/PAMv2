package proxy_test

import (
	"context"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/sshca"
	"github.com/morandeirachema/pamv2/internal/sshca/sshdtest"
	"github.com/morandeirachema/pamv2/internal/sshca/transittest"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestASessionCertificateFromVault is PAMv2's Phase 27 at the gateway: with
// the authority's key in Vault Transit (in-process here; a real Vault is
// sshca's TestTheCAKeyInARealVault), a person's session on a target that
// trusts only that authority opens, the certificate signed in Vault and never
// with a key the process holds. With PAM_TEST_SSHD the target is a real
// OpenSSH server.
func TestASessionCertificateFromVault(t *testing.T) {
	f := transittest.Start(t, "ecdsa-p256")
	signer, err := sshca.NewTransitSigner(context.Background(), f.Server.URL, f.Token, transittest.Key)
	if err != nil {
		t.Fatal(err)
	}
	ca := sshca.New(signer)
	st := memstore.New()
	v := mustVault(t)
	user := upstreamUser
	var real *sshdtest.Server
	if os.Getenv("PAM_TEST_SSHD") != "" {
		real = sshdtest.Start(t, ca.PublicKey())
		user = real.User
		host, portText, _ := net.SplitHostPort(real.Addr)
		port, _ := strconv.Atoi(portText)
		// The account the real sshd runs as is the test's own user.
		tg := &store.Target{Name: "web-zsp", Host: host, Port: port, OSType: "linux", Protocol: "ssh"}
		if err := st.CreateTarget(context.Background(), tg); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateCredential(context.Background(), &store.Credential{TargetID: tg.ID, Username: user, SecretType: "ssh_ca"}); err != nil {
			t.Fatal(err)
		}
	} else {
		host, port := startCertUpstream(t, ca.PublicKey(), upstreamUser, targetOutput)
		seedZSPTarget(t, st, "web-zsp", host, port)
	}
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{
		HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second,
		CA: ca, CertTTL: time.Minute, Sessions: session.NewRegistry(),
	})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveProxy(t, px)
	client, err := dialProxy(t, addr, user+"@web-zsp", proxyAPIKey)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("a session whose certificate Vault signed: %v", err)
	}
	command, want := "whoami", targetOutput
	if real != nil {
		command, want = "echo through-the-gateway", "through-the-gateway\n"
	}
	out, err := sess.Output(command)
	if err != nil || string(out) != want {
		t.Fatalf("through the gateway: %q %v", out, err)
	}
	sess.Close()
	if seen, _ := waitForAudit(t, st, "session.cert_issued"); !seen["session.cert_issued"] {
		t.Fatal("the certificate's issue is not on record")
	}
}
