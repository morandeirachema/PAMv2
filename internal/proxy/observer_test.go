package proxy_test

import (
	"context"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestObserverSessionRefusesExec proves a read-only "+observe" session may
// authenticate and open a channel, but cannot run a command (exec is refused) —
// so an observer sees output without injecting keystrokes.
func TestObserverSessionRefusesExec(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	addr := startProxy(t, st, v, t.TempDir())

	client, err := dialProxy(t, addr, "web-01+observe", proxyAPIKey)
	if err != nil {
		t.Fatalf("auth should pass: %v", err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("open channel: %v", err)
	}
	defer sess.Close()
	if out, err := sess.Output("run"); err == nil {
		t.Fatalf("observer must not be able to exec, got output %q", out)
	}
}

// TestObserverSessionRefusesSubsystem is exec's sibling: a read-only session
// cannot open a subsystem either, so an observer cannot move files over SFTP.
func TestObserverSessionRefusesSubsystem(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	addr := startProxy(t, st, v, t.TempDir())

	client, err := dialProxy(t, addr, "web-01+observe", proxyAPIKey)
	if err != nil {
		t.Fatalf("auth should pass: %v", err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("open channel: %v", err)
	}
	defer sess.Close()
	if err := sess.RequestSubsystem("sftp"); err == nil {
		t.Fatal("observer must not be able to open a subsystem")
	}
}

// TestInteractiveSessionStillRuns is the contrast: without the +observe suffix,
// the same target executes normally.
func TestInteractiveSessionStillRuns(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	addr := startProxy(t, st, v, t.TempDir())

	client, err := dialProxy(t, addr, "web-01", proxyAPIKey)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	defer sess.Close()
	out, err := sess.Output("run")
	if err != nil || string(out) != targetOutput {
		t.Fatalf("interactive exec: out=%q err=%v", out, err)
	}
}

// TestObserverSessionKeepsTheTargetsRights proves a read-only session is held
// to the target's rights like any other: against a target that allows only
// SFTP, "+observe" opens no shell, and the refusal is audited with the right it
// lacked. Until the 2026-12 review the observer's hooks refused exec and
// subsystems and checked nothing else, so the shell the target's rights
// withheld from everybody was opened for whoever asked to watch.
func TestObserverSessionKeepsTheTargetsRights(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := memstore.New()
	v := mustVault(t)
	target := seedTarget(t, st, v, host, port)
	target.Rights = store.RightSSHSFTP
	if err := st.UpdateTarget(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	addr := startProxy(t, st, v, t.TempDir())

	client, err := dialProxy(t, addr, "web-01+observe", proxyAPIKey)
	if err != nil {
		t.Fatalf("auth should pass: %v", err)
	}
	defer client.Close()
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("open channel: %v", err)
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)
	if ok, err := ch.SendRequest("shell", true, nil); err == nil && ok {
		t.Fatal("an observer was given the shell the target's rights withhold")
	}
	waitForAuditDetail(t, st, "session.right_denied", "target:web-01 cred_user:"+upstreamUser+" right:"+store.RightSSHShell)
}
