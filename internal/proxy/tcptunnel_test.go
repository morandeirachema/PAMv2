package proxy_test

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// madeUp is a server speaking a protocol PAMv2 has never heard of: a line in,
// "ACK:" and the line in capitals out.
func madeUp(t *testing.T) (string, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					_, _ = io.WriteString(c, "ACK:"+strings.ToUpper(line))
				}
			}(c)
		}
	}()
	a := l.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

// pcapStreams reads a classic pcap of LINKTYPE_RAW IPv4/TCP packets back into
// what each side sent, the person (from 192.0.2.1) and the target.
func pcapStreams(t *testing.T, raw []byte) (fromPerson, fromTarget string) {
	t.Helper()
	if len(raw) < 24 || binary.LittleEndian.Uint32(raw) != 0xa1b2c3d4 || binary.LittleEndian.Uint32(raw[20:]) != 101 {
		t.Fatalf("not a raw-IP pcap: % x", raw[:min(24, len(raw))])
	}
	var a, b strings.Builder
	for off := 24; off+16 <= len(raw); {
		n := int(binary.LittleEndian.Uint32(raw[off+8:]))
		pkt := raw[off+16 : off+16+n]
		off += 16 + n
		if pkt[0]>>4 != 4 || pkt[9] != 6 {
			t.Fatalf("not an IPv4/TCP packet")
		}
		ihl := int(pkt[0]&0x0f) * 4
		thl := int(pkt[ihl+12]>>4) * 4
		payload := pkt[ihl+thl:]
		if net.IP(pkt[12:16]).Equal(net.IPv4(192, 0, 2, 1)) {
			a.Write(payload)
		} else {
			b.Write(payload)
		}
	}
	return a.String(), b.String()
}

func auditWith(t *testing.T, st store.Store, action, part string) *store.AuditEvent {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		evs, _ := st.ListAudit(context.Background(), 1000)
		for i := range evs {
			if evs[i].Action == action && strings.Contains(evs[i].Detail, part) {
				return &evs[i]
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil
}

// TestATunnelToWhatSpeaksNoProtocol is PAMv2's Phase 21: a tcp target is a
// host and a port speaking a made-up protocol; a person granted it reaches it
// through the gateway with a forwarded port, nothing injected, and the
// capture read back is what each side sent, its digest the one the trail
// recorded; the tunnel is a live session while it is open; a person with no
// grant on the target cannot open the port, a shell or another port is
// refused, and a capture past its ceiling ends the session.
func TestATunnelToWhatSpeaksNoProtocol(t *testing.T) {
	ctx := context.Background()
	host, port := madeUp(t)
	st := memstore.New()
	v := mustVault(t)
	tg := &store.Target{Name: "plc-1", Host: host, Port: port, OSType: "linux", Protocol: "tcp"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: tg.ID, SubjectType: "user", Subject: "pat"}); err != nil {
		t.Fatal(err)
	}
	signedIn := func(name string) string {
		t.Helper()
		token := name + "-session-token"
		if err := st.CreateSession(ctx, &store.Session{Username: name, Role: string(auth.RoleUser), TokenHash: auth.TokenHash(token), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		return token
	}
	pat, quinn := signedIn("pat"), signedIn("quinn")
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	reg := session.NewRegistry()
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: dir, DialTimeout: 5 * time.Second,
		Sessions: reg, TCPCapture: true, TCPCaptureMaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveProxy(t, px)
	dest := net.JoinHostPort(host, strconv.Itoa(port))

	c, err := dialProxy(t, addr, "tunnel@plc-1", pat)
	if err != nil {
		t.Fatalf("pat's sign-in: %v", err)
	}
	conn, err := c.Dial("tcp", dest)
	if err != nil {
		t.Fatalf("the forwarded port: %v", err)
	}
	if _, err := io.WriteString(conn, "hello plc\n"); err != nil {
		t.Fatal(err)
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || reply != "ACK:HELLO PLC\n" {
		t.Fatalf("through the gateway the target said %q (%v)", reply, err)
	}
	if live := reg.List(); len(live) != 1 || live[0].Protocol != "tcp" || live[0].Target != "plc-1" || live[0].Actor != "pat" {
		t.Fatalf("the open tunnel is not a live session: %+v", live)
	}
	if _, err := c.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port+1))); err == nil {
		t.Fatal("a tcp target forwarded to another port")
	}
	if _, err := c.NewSession(); err == nil {
		t.Fatal("a tcp target opened a shell")
	}
	conn.Close()
	c.Close()

	rec := auditWith(t, st, "session.record", "proto:tcp target:plc-1")
	if rec == nil {
		t.Fatal("no session.record row for the tunnel")
	}
	if end := auditWith(t, st, "session.end", "protocol:tcp sent:10 received:14"); end == nil {
		t.Fatal("no session.end row with the two byte counts")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "*.pcap"))
	if len(matches) != 1 {
		t.Fatalf("captures: %v", matches)
	}
	raw, err := os.ReadFile(matches[0]) // #nosec G304 -- the test's own temporary directory
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if !strings.Contains(rec.Detail, "sha256:"+hex.EncodeToString(sum[:])) {
		t.Fatalf("the capture's digest is not the one recorded: %s", rec.Detail)
	}
	person, target := pcapStreams(t, raw)
	if person != "hello plc\n" || target != "ACK:HELLO PLC\n" {
		t.Fatalf("the capture read back: person %q target %q", person, target)
	}

	// No grant: the connection is admitted to sign-in and refused every
	// channel; the port is never opened.
	q, err := dialProxy(t, addr, "tunnel@plc-1", quinn)
	if err == nil {
		if _, err := q.Dial("tcp", dest); err == nil {
			t.Fatal("a person with no grant on the target opened its port")
		}
		q.Close()
	}

	// A capture past its ceiling ends the session.
	small, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second,
		TCPCapture: true, TCPCaptureMaxBytes: 12})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := dialProxy(t, serveProxy(t, small), "tunnel@plc-1", pat)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	conn2, err := c2.Dial("tcp", dest)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn2, "hello plc\n") // 10 bytes: within; the 14 back are not
	if _, err := io.ReadAll(conn2); err != nil && err != io.EOF {
		t.Logf("read after the ceiling: %v", err)
	}
	if auditWith(t, st, "session.record_limit", "proto:tcp target:plc-1") == nil {
		t.Fatal("a capture past its ceiling did not end the session")
	}
}
