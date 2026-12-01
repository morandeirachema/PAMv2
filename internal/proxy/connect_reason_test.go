package proxy_test

// connect_reason_test.go covers Phase 301 on the session proxies: a target
// that requires a typed justification is not reached without one, the SSH
// gateway asks for it in-band, and what was typed is on the row that opens
// the session.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv1/internal/auth"
	"github.com/morandeirachema/pamv1/internal/proxy"
	"github.com/morandeirachema/pamv1/internal/store"
	"github.com/morandeirachema/pamv1/internal/store/memstore"
	"github.com/morandeirachema/pamv1/internal/testutil"
)

// breakGlassTestKey is the emergency key these tests' resolver accepts.
const breakGlassTestKey = "emergency-key-for-the-reason-tests"

// dialAnswering opens an SSH client to the proxy that answers the password
// with the PAM API key and any keyboard-interactive prompt with answer —
// recording the prompts it was shown.
func dialAnswering(addr, login, key, answer string, prompts *[]string) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: login,
		Auth: []ssh.AuthMethod{
			ssh.Password(key),
			ssh.KeyboardInteractive(func(_, instruction string, questions []string, _ []bool) ([]string, error) {
				*prompts = append(*prompts, questions...)
				out := make([]string, len(questions))
				for i := range out {
					out[i] = answer
				}
				return out, nil
			}),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
}

// reasonProxy starts a proxy in front of an upstream that accepts only the
// vaulted password, with one target that may or may not require a reason.
func reasonProxy(t *testing.T, targetRequires, globalRequires bool) (string, store.Store) {
	t.Helper()
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	target := seedTarget(t, st, v, host, port)
	if targetRequires {
		target.RequireReason = true
		if err := st.UpdateTarget(context.Background(), target); err != nil {
			t.Fatal(err)
		}
	}
	bg := sha256.Sum256([]byte(breakGlassTestKey))
	resolver, err := auth.NewResolver(st, proxyAPIKey, hex.EncodeToString(bg[:]))
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{
		HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second, RequireReason: globalRequires,
	})
	if err != nil {
		t.Fatal(err)
	}
	return serveProxy(t, px), st
}

// rowWith returns the first audit row of action whose detail contains want.
func rowWith(t *testing.T, st store.Store, action, want string) string {
	t.Helper()
	var detail string
	testutil.WaitFor(t, 3*time.Second, func() bool {
		events, err := st.ListAudit(context.Background(), 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if e.Action == action && strings.Contains(e.Detail, want) {
				detail = e.Detail
				return true
			}
		}
		return false
	})
	return detail
}

// TestAReasonIsAskedForAndRecordedWithTheSession is the phase in one test.
// The target requires a justification. An interactive client is prompted
// after its password, answers, and gets its session; the reason — cleaned —
// is on the session.start row. A client that cannot answer a prompt gets no
// session, and neither does one whose answer is not a reason.
func TestAReasonIsAskedForAndRecordedWithTheSession(t *testing.T) {
	addr, st := reasonProxy(t, true, false)

	var prompts []string
	client, err := dialAnswering(addr, "web-01", proxyAPIKey, "  CHG-4411   restart the\tbilling service ", &prompts)
	if err != nil {
		t.Fatalf("dial with a reason: %v", err)
	}
	if len(prompts) != 1 || prompts[0] != "Reason for access: " {
		t.Fatalf("prompts shown = %q, want exactly the reason prompt", prompts)
	}
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("session after giving a reason: %v", err)
	}
	out, err := sess.Output("whoami")
	if err != nil || string(out) != targetOutput {
		t.Fatalf("exec = %q, %v", out, err)
	}
	sess.Close()
	client.Close()
	start := rowWith(t, st, "session.start", "target:web-01")
	if !strings.Contains(start, ` reason:"CHG-4411 restart the billing service"`) {
		t.Fatalf("session.start = %q, want the cleaned reason on it", start)
	}

	// A client that offers only a password cannot be asked, and is refused.
	if c, err := dialProxy(t, addr, "web-01", proxyAPIKey); err == nil {
		c.Close()
		t.Fatal("a client that cannot answer a prompt reached a target that requires a reason")
	}
	// An answer that is not a reason opens nothing.
	prompts = nil
	if c, err := dialAnswering(addr, "web-01", proxyAPIKey, "fix", &prompts); err == nil {
		c.Close()
		t.Fatal("a three-letter answer was accepted as a justification")
	}
	// Exactly one session was ever started.
	events, err := st.ListAudit(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	starts := 0
	for _, e := range events {
		if e.Action == "session.start" {
			starts++
		}
	}
	if starts != 1 {
		t.Fatalf("session.start rows = %d, want 1", starts)
	}
}

// TestNoReasonIsAskedWhereNoneIsRequired pins the default: an ordinary
// target is reached exactly as before — no prompt, no reason field — and the
// deployment-wide setting turns the prompt on for the same target.
func TestNoReasonIsAskedWhereNoneIsRequired(t *testing.T) {
	addr, st := reasonProxy(t, false, false)
	var prompts []string
	client, err := dialAnswering(addr, "web-01", proxyAPIKey, "unused answer", &prompts)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	sess.Close()
	client.Close()
	if len(prompts) != 0 {
		t.Fatalf("an ordinary target prompted: %q", prompts)
	}
	if start := rowWith(t, st, "session.start", "target:web-01"); strings.Contains(start, "reason:") {
		t.Fatalf("session.start of an ordinary target = %q, want no reason field", start)
	}

	addr, _ = reasonProxy(t, false, true)
	prompts = nil
	client, err = dialAnswering(addr, "web-01", proxyAPIKey, "quarterly access review", &prompts)
	if err != nil {
		t.Fatalf("dial under the deployment-wide setting: %v", err)
	}
	client.Close()
	if len(prompts) != 1 {
		t.Fatalf("PAM_REQUIRE_CONNECT_REASON did not prompt: %q", prompts)
	}
}

// TestBreakGlassIsNotHeldToAReason: the emergency key reaches a target that
// requires a justification without being asked for one — it is loudly
// audited on its own account, and must work when nothing else does.
func TestBreakGlassIsNotHeldToAReason(t *testing.T) {
	addr, st := reasonProxy(t, true, false)
	client, err := dialProxy(t, addr, "web-01", breakGlassTestKey)
	if err != nil {
		t.Fatalf("break-glass dial: %v", err)
	}
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("break-glass session: %v", err)
	}
	sess.Close()
	client.Close()
	rowWith(t, st, "session.start", "target:web-01")
}
