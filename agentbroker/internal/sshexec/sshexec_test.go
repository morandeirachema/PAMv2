package sshexec

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"golang.org/x/crypto/ssh"
)

func TestExec(t *testing.T) {
	srv := sshtest.Start(t, "root", "vaulted-pw")
	c := Config{Timeout: 5 * time.Second, MaxOutput: 64 * 1024}
	ctx := context.Background()

	res, err := c.Exec(ctx, srv.Host, srv.Port, "root", "vaulted-pw", "uptime")
	if err != nil || res.Output != "ran: uptime\n" || res.ExitCode != 0 || res.Truncated {
		t.Fatalf("%+v %v", res, err)
	}
	// A non-zero exit is a result, not an error; stderr is captured.
	res, err = c.Exec(ctx, srv.Host, srv.Port, "root", "vaulted-pw", "exit 7")
	if err != nil || res.ExitCode != 7 || !strings.Contains(res.Output, "failing") {
		t.Fatalf("%+v %v", res, err)
	}
	// Wrong secret: the server refuses, and that is the whole point of the proof.
	if _, err := c.Exec(ctx, srv.Host, srv.Port, "root", "wrong", "uptime"); err == nil || !strings.Contains(err.Error(), "auth failed") {
		t.Fatalf("wrong password accepted: %v", err)
	}
	if srv.FailedAuths() != 1 || len(srv.Commands()) != 2 {
		t.Fatalf("server saw %d failed auths, %v", srv.FailedAuths(), srv.Commands())
	}
	// Output cap.
	res, err = c.Exec(ctx, srv.Host, srv.Port, "root", "vaulted-pw", "big")
	if err != nil || !res.Truncated || len(res.Output) != 64*1024 {
		t.Fatalf("cap: %d truncated=%v %v", len(res.Output), res.Truncated, err)
	}
	// Host-key pinning: a callback that rejects the key refuses the dial.
	pinned := c
	pinned.HostKeyCallback = ssh.FixedHostKey(srv.HostKey)
	if _, err := pinned.Exec(ctx, srv.Host, srv.Port, "root", "vaulted-pw", "uptime"); err != nil {
		t.Fatalf("pinned to the right key: %v", err)
	}
	other := sshtest.Start(t, "root", "vaulted-pw")
	pinned.HostKeyCallback = ssh.FixedHostKey(other.HostKey)
	if _, err := pinned.Exec(ctx, srv.Host, srv.Port, "root", "vaulted-pw", "uptime"); err == nil {
		t.Fatal("wrong host key accepted")
	}
	// Bad key material.
	if _, err := c.Exec(ctx, srv.Host, srv.Port, "root", "-----BEGIN OPENSSH PRIVATE KEY-----\ngarbage\n", "uptime"); err == nil {
		t.Fatal("garbage key accepted")
	}
	// Cancelled context.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.Exec(cctx, srv.Host, srv.Port, "root", "vaulted-pw", "uptime"); err == nil {
		t.Fatal("cancelled context ran")
	}
}
