package api

import (
	"context"
	"encoding/json"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/analytics"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestNoScheduleScansNothing (PAMv2's Phase 28): with no interval the worker
// returns at once and no target is contacted; with one, a pass reaches every
// ssh target with a login, as system-ssh-key-scan, and a target that fails is
// on record and stops nothing.
func TestNoScheduleScansNothing(t *testing.T) {
	srv, st := newRetentionServer(t, t.TempDir())
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			c.Close() // not an sshd: every scan of it fails
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	for _, name := range []string{"db-01", "db-02"} {
		tg := &store.Target{Name: name, Host: "127.0.0.1", Port: addr.Port, OSType: "linux", Protocol: "ssh"}
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		c := &store.Credential{TargetID: tg.ID, Username: "root", SecretType: "password"}
		if err := st.CreateCredential(ctx, c); err != nil {
			t.Fatal(err)
		}
		enc, err := srv.vault.Encrypt(ctx, "pw", store.CredentialAAD(tg.ID, c.ID))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateCredentialSecretEnc(ctx, c.ID, enc); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() { srv.RunSSHKeyScanWorker(ctx, 0); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("with no interval the worker should return at once")
	}
	if n := conns.Load(); n != 0 {
		t.Fatalf("with no schedule a target was contacted %d times", n)
	}
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go srv.RunSSHKeyScanWorker(wctx, time.Hour)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		events, _ := st.ListAudit(ctx, 0)
		failed := map[string]bool{}
		for _, e := range events {
			if e.Action == "target.ssh_keys_scan_failed" && e.Actor == sshKeyScanActor {
				for _, n := range []string{"db-01", "db-02"} {
					if strings.Contains(e.Detail, "target:"+n+" ") {
						failed[n] = true
					}
				}
			}
		}
		if len(failed) == 2 {
			return
		}
	}
	t.Fatal("the scheduled pass did not reach both targets")
}

// TestTheAdministrationMCPReadsTheKeyFindings (PAMv2's Phase 28): what
// pam___findings answers, Insights.Findings, carries the standing keys' findings
// beside the risk engine's, so an administrator's agent sees them too. No
// agent tool scans.
func TestTheAdministrationMCPReadsTheKeyFindings(t *testing.T) {
	srv, st := newRetentionServer(t, t.TempDir())
	srv.analytics = analytics.New(analytics.Config{})
	ctx := context.Background()
	tg := &store.Target{Name: "db-01", Host: "10.0.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceSSHKeyScan(ctx, store.SSHKeyScan{TargetID: tg.ID, ScannedAt: time.Now(), CredentialID: 1},
		[]store.DiscoveredSSHKey{{Account: "root", Privileged: true, File: "/root/.ssh/authorized_keys", Fingerprint: "SHA256:stranger", KeyType: "ssh-ed25519", Bits: 256}}); err != nil {
		t.Fatal(err)
	}
	out, err := srv.Insights().Findings(ctx, url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	if !strings.Contains(string(b), `"ssh_key_findings"`) || !strings.Contains(string(b), "root@db-01 SHA256:stranger") {
		t.Fatalf("the administration MCP's findings: %s", b)
	}
}
