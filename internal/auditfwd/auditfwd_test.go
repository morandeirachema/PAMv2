package auditfwd_test

// auditfwd_test.go exercises the server's stream as pam-server builds it (the
// one engine, the server forwarder's cursor and lease, a syslog sink) against
// a real in-process syslog listener (UDP), so the wire path — format, framing,
// cursor advance — is proven end to end, not mocked.

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auditfwd"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// udpSink listens on a loopback UDP port and returns its address plus a channel of
// received message strings.
func udpSink(t *testing.T) (string, <-chan string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	msgs := make(chan string, 64)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			msgs <- string(buf[:n])
		}
	}()
	return pc.LocalAddr().String(), msgs
}

// collect drains up to want messages from ch within the timeout.
func collect(t *testing.T, ch <-chan string, want int) []string {
	t.Helper()
	var got []string
	deadline := time.After(3 * time.Second)
	for len(got) < want {
		select {
		case m := <-ch:
			got = append(got, m)
		case <-deadline:
			t.Fatalf("received %d/%d forwarded messages", len(got), want)
		}
	}
	return got
}

func seedAudit(t *testing.T, st store.Store, actions ...string) {
	t.Helper()
	for _, a := range actions {
		if err := st.AppendAudit(context.Background(), &store.AuditEvent{Actor: "alice", Action: a, Detail: "target:web-01"}); err != nil {
			t.Fatal(err)
		}
	}
}

// stream is the server's stream as pam-server builds it (serverStream): the
// engine with the server forwarder's cursor and lease, starting at the
// trail's head, and a syslog sink in the server's format.
func stream(t *testing.T, st store.Store, c auditfwd.SyslogConfig) *auditfwd.Exporter {
	t.Helper()
	if c.App == "" {
		c.App = "PAMv1"
	}
	sink, err := auditfwd.NewSyslog(c)
	if err != nil {
		t.Fatal(err)
	}
	e, err := auditfwd.New(auditfwd.ServerSource(st), auditfwd.Config{Sink: sink, Interval: time.Second,
		CursorKey: auditfwd.ServerCursorKey, LeaseKey: auditfwd.ServerLeaseKey, StartAtHead: true,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	return e
}

// failures is how many failed turns an exporter counts.
func failures(e *auditfwd.Exporter) int {
	s, _ := e.Status(context.Background())
	return s.Failures
}

// quiet asserts nothing more arrives.
func quiet(t *testing.T, ch <-chan string, why string) {
	t.Helper()
	select {
	case m := <-ch:
		t.Fatalf("%s: %q", why, m)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestForwardRFC5424 proves new audit events are forwarded as RFC 5424 syslog and
// that the cursor advances so a second turn sends nothing.
func TestForwardRFC5424(t *testing.T) {
	ctx := context.Background()
	addr, sink := udpSink(t)
	st := memstore.New()
	seedAudit(t, st, "before.start")
	fwd := stream(t, st, auditfwd.SyslogConfig{Network: "udp", Addr: addr, Format: auditfwd.FormatRFC5424})
	// A fresh stream starts "from now": the rows before it are not sent.
	fwd.Step(ctx)
	quiet(t, sink, "a fresh stream replayed the history")

	seedAudit(t, st, "target.create", "credential.reveal")
	fwd.Step(ctx)
	got := collect(t, sink, 2)
	joined := strings.Join(got, "\n")
	for _, want := range []string{"<110>1", "target.create", "credential.reveal", "actor=alice"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("forwarded syslog missing %q:\n%s", want, joined)
		}
	}
	// The cursor advanced: a second turn with no new events sends nothing.
	fwd.Step(ctx)
	quiet(t, sink, "a second turn re-sent an already-forwarded event")
}

// TestForwardCEF proves the ArcSight CEF format.
func TestForwardCEF(t *testing.T) {
	ctx := context.Background()
	addr, sink := udpSink(t)
	st := memstore.New()
	fwd := stream(t, st, auditfwd.SyslogConfig{Network: "udp", Addr: addr, Format: auditfwd.FormatCEF})
	fwd.Step(ctx) // the cursor to "now"
	seedAudit(t, st, "session.kill")
	fwd.Step(ctx)
	m := collect(t, sink, 1)[0]
	for _, want := range []string{"CEF:0|PAMv1|", "|session.kill|", "suser=alice"} {
		if !strings.Contains(m, want) {
			t.Fatalf("CEF record missing %q: %q", want, m)
		}
	}
}

// TestForwardResumesFromCursor proves a new stream resumes from the persisted
// cursor rather than replaying history (a restart does not double-send), and
// that the cursor the server's forwarder kept before PAMv2's Phase 6 is the
// one it resumes from.
func TestForwardResumesFromCursor(t *testing.T) {
	ctx := context.Background()
	addr, sink := udpSink(t)
	st := memstore.New()
	seedAudit(t, st, "a.one", "a.two")

	// The first stream initializes the cursor to "now" (2 pre-existing
	// events), so they are NOT replayed; then a new event is forwarded.
	f1 := stream(t, st, auditfwd.SyslogConfig{Network: "udp", Addr: addr})
	f1.Step(ctx)
	seedAudit(t, st, "a.three")
	f1.Step(ctx)
	if m := collect(t, sink, 1)[0]; !strings.Contains(m, "a.three") {
		t.Fatalf("want the new event, got %q", m)
	}
	f1.Release(ctx)

	// A second stream (a "restarted" process) shares the store's persisted
	// cursor and must not re-send a.three.
	f2 := stream(t, st, auditfwd.SyslogConfig{Network: "udp", Addr: addr})
	f2.Step(ctx)
	quiet(t, sink, "a restarted stream replayed an already-sent event")

	// A cursor the forwarder left (the same key) is where a stream resumes.
	st2 := memstore.New()
	seedAudit(t, st2, "b.one", "b.two", "b.three")
	rows, _ := st2.AuditSince(ctx, 0, 10)
	if err := st2.PutSetting(ctx, &store.Setting{Key: auditfwd.ServerCursorKey, Value: strconv.FormatInt(rows[0].ID, 10)}); err != nil {
		t.Fatal(err)
	}
	f3 := stream(t, st2, auditfwd.SyslogConfig{Network: "udp", Addr: addr})
	f3.Step(ctx)
	if got := collect(t, sink, 2); !strings.Contains(got[0], "b.two") || !strings.Contains(got[1], "b.three") {
		t.Fatalf("not resumed from the forwarder's cursor: %q", got)
	}
}

// TestForwardTCP proves the tcp transport frames one record per line.
func TestForwardTCP(t *testing.T) {
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	lines := make(chan string, 8)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 8192)
		n, _ := c.Read(buf)
		lines <- string(buf[:n])
	}()
	st := memstore.New()
	fwd := stream(t, st, auditfwd.SyslogConfig{Network: "tcp", Addr: ln.Addr().String(), Format: auditfwd.FormatLEEF})
	fwd.Step(ctx)
	seedAudit(t, st, "session.start")
	fwd.Step(ctx)
	got := collect(t, lines, 1)[0]
	if !strings.HasPrefix(got, "LEEF:2.0|PAMv1|") || !strings.HasSuffix(got, "\n") {
		t.Fatalf("tcp record: %q", got)
	}
}

// TestForwardRejectsBadConfig covers the sink's validation.
func TestForwardRejectsBadConfig(t *testing.T) {
	for name, c := range map[string]auditfwd.SyslogConfig{
		"missing address": {Network: "udp"},
		"bad network":     {Network: "sctp", Addr: "x:1"},
		"bad format":      {Network: "tcp", Addr: "x:1", Format: "xml"},
	} {
		if _, err := auditfwd.NewSyslog(c); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
