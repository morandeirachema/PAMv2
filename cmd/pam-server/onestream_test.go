package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	agentconfig "github.com/morandeirachema/pamv2/internal/agents/config"
	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/auditfwd"
	"github.com/morandeirachema/pamv2/internal/config"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestOneStreamIsOne holds pam-server's SIEM stream to one (PAMv2's Phase 6,
// step 4b): set by the server's settings or by the agent broker's, never both;
// none without either; on the agent broker's cursor and lease, the server
// forwarder's cursor taken over when the one stream has none yet.
func TestOneStreamIsOne(t *testing.T) {
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	server := &config.Config{AuditForwardAddr: "127.0.0.1:9", AuditForwardProto: "udp", AuditForwardFormat: "cef", AuditForwardIntervalSec: 10}
	agent := &agentconfig.Config{SIEMURL: "https://siem.example/ingest"}
	none := &config.Config{}
	var alerts alert.Notifier = alert.Noop{}

	if _, err := oneStream(ctx, server, agent, memstore.New(), alerts, quiet); err == nil || !strings.Contains(err.Error(), "both set") {
		t.Fatalf("both settings families: %v", err)
	}
	if e, err := oneStream(ctx, none, nil, memstore.New(), alerts, quiet); e != nil || err != nil {
		t.Fatalf("no stream set: %v %v", e, err)
	}
	if e, err := oneStream(ctx, none, &agentconfig.Config{}, memstore.New(), alerts, quiet); e != nil || err != nil {
		t.Fatalf("the agent broker without a sink: %v %v", e, err)
	}

	// The server's settings: its sink, the forwarder's cursor taken over.
	st := memstore.New()
	for k, v := range map[string]string{auditfwd.ServerCursorKey: "7", auditfwd.ServerLeaseKey: "123 old-replica n"} {
		if err := st.PutSetting(ctx, &store.Setting{Key: k, Value: v}); err != nil {
			t.Fatal(err)
		}
	}
	e, err := oneStream(ctx, server, nil, st, alerts, quiet)
	if err != nil || e == nil {
		t.Fatalf("the server's settings: %v %v", e, err)
	}
	if s, _ := e.Status(ctx); s.Sink != "syslog" || s.Cursor != 7 {
		t.Fatalf("the one stream from the server's settings: %+v", s)
	}
	for _, k := range []string{auditfwd.ServerCursorKey, auditfwd.ServerLeaseKey} {
		if _, err := st.GetSetting(ctx, k); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s outlived the takeover: %v", k, err)
		}
	}

	// The agent broker's settings: its sink; a cursor of its own is kept over
	// the forwarder's.
	st2 := memstore.New()
	if err := st2.PutSetting(ctx, &store.Setting{Key: auditfwd.CursorKey, Value: "42"}); err != nil {
		t.Fatal(err)
	}
	if err := st2.PutSetting(ctx, &store.Setting{Key: auditfwd.ServerCursorKey, Value: "7"}); err != nil {
		t.Fatal(err)
	}
	e2, err := oneStream(ctx, none, agent, st2, alerts, quiet)
	if err != nil || e2 == nil {
		t.Fatalf("the agent broker's settings: %v %v", e2, err)
	}
	if s, _ := e2.Status(ctx); s.Sink != "https" || s.Cursor != 42 {
		t.Fatalf("the one stream from the agent broker's settings: %+v", s)
	}
	if _, err := st2.GetSetting(ctx, auditfwd.ServerCursorKey); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the forwarder's cursor outlived the takeover: %v", err)
	}
}
