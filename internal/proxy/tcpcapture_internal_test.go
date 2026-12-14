package proxy

import (
	"context"
	"errors"
	"testing"

	"github.com/morandeirachema/pamv2/internal/store"
)

// TestATunnelStopsWhenItsCaptureFails (fixed in v0.3.1): with
// PAM_REQUIRE_RECORDING set, a tcp tunnel whose capture can no longer be
// written (a full disk, a sealer failure) stops carrying bytes, as it does
// past the capture's ceiling; without it the tunnel goes on, on record. Every
// error but the ceiling was treated as none, and the bytes were carried with
// nothing captured.
func TestATunnelStopsWhenItsCaptureFails(t *testing.T) {
	env := newTestEnv(t)
	p := termProxy(t, env)
	target := &store.Target{Name: "plc-01"}
	diskFull := errors.New("write /var/lib/pam/recordings/x.pcap: no space left on device")
	for _, required := range []bool{true, false} {
		p.requireRec = required
		ended := 0
		g := &captureGuard{p: p, ctx: context.Background(), actor: "alice", target: target, end: func() { ended++ }}
		if g.stop(nil) {
			t.Fatal("a capture that wrote stopped the tunnel")
		}
		if got := g.stop(diskFull); got != required {
			t.Fatalf("required %t: a failed capture stopped the tunnel: %t", required, got)
		}
		g.stop(diskFull) // the next segment fails too
		if (ended > 0) != required {
			t.Fatalf("required %t: the session ended %d times", required, ended)
		}
	}
	rows, _ := env.st.ListAudit(context.Background(), 100)
	failed := map[string]int{}
	for _, e := range rows {
		if e.Action == "session.record_failed" {
			failed[e.Detail[:len("proto:tcp target:plc-01 required:true")]]++
		}
	}
	if failed["proto:tcp target:plc-01 required:true"] != 1 || failed["proto:tcp target:plc-01 required:fals"] != 1 {
		t.Fatalf("each failed capture is recorded once: %v", failed)
	}
	// The ceiling ends it whatever the setting.
	p.requireRec = false
	ended := 0
	g := &captureGuard{p: p, ctx: context.Background(), actor: "alice", target: target, end: func() { ended++ }}
	if !g.stop(errCaptureFull) || ended != 1 || !auditSaw(t, env.st, "session.record_limit", "proto:tcp target:plc-01") {
		t.Fatal("past the capture's ceiling the tunnel goes on")
	}
}
