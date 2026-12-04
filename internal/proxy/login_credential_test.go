package proxy_test

// login_credential_test.go covers the defect Phase 298 found on the way: a
// credential that is not a way to log in — a vaulted file, a TOTP seed — was
// a candidate for opening a session, and the SSH proxy presented anything
// that was not a key or a certificate to the target AS A PASSWORD.

import (
	"context"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// addCredential vaults one more credential of the given type on a target.
func addCredential(t *testing.T, st store.Store, v *vault.Vault, target *store.Target, username, secretType, secret string) {
	t.Helper()
	ctx := context.Background()
	c := &store.Credential{TargetID: target.ID, Username: username, SecretType: secretType}
	if err := st.CreateCredential(ctx, c); err != nil {
		t.Fatal(err)
	}
	enc, err := v.Encrypt(ctx, secret, store.CredentialAAD(target.ID, c.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCredentialSecretEnc(ctx, c.ID, enc); err != nil {
		t.Fatal(err)
	}
}

// TestAVaultedFileIsNeverALogin: a target's FIRST credential is a vaulted
// file and its second the real login. "The target's credential" used to mean
// the first one, so the file's content went to the target as a password and
// the session failed. The upstream here accepts only the real password, so a
// session that opens proves the file was passed over — and naming the file's
// account explicitly is refused before anything is dialed.
func TestAVaultedFileIsNeverALogin(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	ctx := context.Background()
	target := &store.Target{Name: "web-01", Host: host, Port: port, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	addCredential(t, st, v, target, "licence", store.SecretTypeFile, "LS0tIGEgdmF1bHRlZCBsaWNlbmNlIGZpbGUgLS0t")
	addCredential(t, st, v, target, "mfa", store.SecretTypeTOTP, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	addCredential(t, st, v, target, upstreamUser, store.SecretTypePassword, upstreamSecret)
	addr := startProxy(t, st, v, t.TempDir())

	// No account named: the first LOGIN credential is used.
	client, err := dialProxy(t, addr, "web-01", proxyAPIKey)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("a target whose first credential is a file could not be reached: %v", err)
	}
	out, err := sess.Output("whoami")
	if err != nil || string(out) != targetOutput {
		t.Fatalf("exec = %q, %v", out, err)
	}
	sess.Close()
	client.Close()

	// Naming the file's or the seed's account opens nothing.
	for _, account := range []string{"licence", "mfa"} {
		c, err := dialProxy(t, addr, account+"@web-01", proxyAPIKey)
		if err != nil {
			continue // refused at connect: equally a pass
		}
		if s, serr := c.NewSession(); serr == nil {
			s.Close()
			c.Close()
			t.Fatalf("a session was opened as %q, which is not a login credential", account)
		}
		c.Close()
	}
	// The one session that opened was as the real account.
	events, err := st.ListAudit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	starts := 0
	for _, e := range events {
		if e.Action == "session.start" {
			starts++
			if !strings.Contains(e.Detail, "cred_user:"+upstreamUser+" ") {
				t.Fatalf("session.start as the wrong account: %s", e.Detail)
			}
		}
	}
	if starts != 1 {
		t.Fatalf("session.start rows = %d, want 1", starts)
	}
}
