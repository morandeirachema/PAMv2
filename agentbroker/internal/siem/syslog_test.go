package siem

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"regexp"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// receiver is an in-process syslog-over-TLS listener (RFC 5425): it reads
// octet-counted frames and keeps each message with the connection it came on.
type receiver struct {
	ln   net.Listener
	pool *x509.CertPool

	mu    sync.Mutex
	msgs  [][]byte
	conns int
	// dropAfter closes a connection once it has delivered this many frames
	// (0 = never).
	dropAfter int
}

func newReceiver(t *testing.T) *receiver {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "syslog.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	r := &receiver{ln: ln, pool: pool}
	t.Cleanup(func() { ln.Close() })
	go r.accept()
	return r
}

func (r *receiver) accept() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		r.mu.Lock()
		r.conns++
		r.mu.Unlock()
		go r.read(c)
	}
}

func (r *receiver) read(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	n := 0
	for {
		lenText, err := br.ReadString(' ')
		if err != nil {
			return
		}
		size, err := strconv.Atoi(lenText[:len(lenText)-1])
		if err != nil || size <= 0 {
			return
		}
		msg := make([]byte, size)
		if _, err := io.ReadFull(br, msg); err != nil {
			return
		}
		r.mu.Lock()
		r.msgs = append(r.msgs, msg)
		drop := r.dropAfter > 0 && n+1 >= r.dropAfter
		r.mu.Unlock()
		n++
		if drop {
			return
		}
	}
}

func (r *receiver) messages() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.msgs...)
}

func (r *receiver) connections() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conns
}

var rfc5424 = regexp.MustCompile(`^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (\[origin software="pamvmcp" swVersion="(?:[^"\\\]]|\\.)*"\]) \x{FEFF}(\{.*\})$`)

// Each record arrives as one octet-counted RFC 5424 message: authpriv at
// warning for a Detection Finding and informational otherwise, the row's
// time in UTC, this host, pamvmcp, the pid, the OCSF class as MSGID, the
// origin structured data, a BOM and the OCSF object carrying the row id.
func TestSyslogOverTLS(t *testing.T) {
	ctx := context.Background()
	r := newReceiver(t)
	st := memstore.New()
	ids := appendRows(t, st, 1, "agent.create")
	ids = append(ids, appendRows(t, st, 1, "command.blocked")...)
	sink, err := NewSyslog(SyslogConfig{Addr: r.ln.Addr().String(), CA: r.pool, Timeout: 2 * time.Second, Hostname: "pam host-1", Version: `v0.1.39 "x"]`})
	if err != nil {
		t.Fatal(err)
	}
	e, _ := New(st, Config{Sink: sink, Interval: time.Second, Log: quiet()})
	e.step(ctx)
	waitFor(t, 3*time.Second, "two messages", func() bool { return len(r.messages()) == 2 })
	evs, _ := st.ListAuditAfter(ctx, 0, 10)
	for i, msg := range r.messages() {
		m := rfc5424.FindSubmatch(msg)
		if m == nil {
			t.Fatalf("not RFC 5424: %q", msg)
		}
		wantPRI := "86"
		if i == 1 {
			wantPRI = "84" // command.blocked is a Detection Finding
		}
		if string(m[1]) != wantPRI {
			t.Fatalf("PRI %s, want %s", m[1], wantPRI)
		}
		ts, err := time.Parse(time.RFC3339Nano, string(m[2]))
		if err != nil || !ts.Equal(evs[i].TS.UTC().Truncate(time.Microsecond)) || !bytes.HasSuffix(m[2], []byte("Z")) {
			t.Fatalf("timestamp %s vs %s: %v", m[2], evs[i].TS, err)
		}
		if string(m[3]) != "pamhost-1" || string(m[4]) != "pamvmcp" {
			t.Fatalf("hostname %q app %q", m[3], m[4])
		}
		if _, err := strconv.Atoi(string(m[5])); err != nil {
			t.Fatalf("procid %q", m[5])
		}
		wantMSGID := "ocsf-6003"
		if i == 1 {
			wantMSGID = "ocsf-2004"
		}
		if string(m[6]) != wantMSGID {
			t.Fatalf("msgid %q", m[6])
		}
		if string(m[7]) != `[origin software="pamvmcp" swVersion="v0.1.39 \"x\"\]"]` {
			t.Fatalf("structured data %s", m[7])
		}
		var o map[string]any
		if err := json.Unmarshal(m[8], &o); err != nil || uid(o) != ids[i] {
			t.Fatalf("msg %s: %v", m[8], err)
		}
	}
	if cursorOf(t, st) != ids[1] {
		t.Fatalf("cursor %d", cursorOf(t, st))
	}
}

// A receiver that drops the connection costs the sink one failed write: it
// dials again for the next batch, and the export carries on to the head.
// (A batch written into a connection the receiver had already closed can be
// lost: TCP gives syslog no acknowledgement. MANUAL says so and recommends
// the HTTPS sink where every batch must land.)
func TestSyslogReconnects(t *testing.T) {
	ctx := context.Background()
	r := newReceiver(t)
	r.dropAfter = 1
	st := memstore.New()
	appendRows(t, st, 1, "agent.create")
	sink, _ := NewSyslog(SyslogConfig{Addr: r.ln.Addr().String(), CA: r.pool, Timeout: time.Second})
	e, _ := New(st, Config{Sink: sink, Batch: 1, Interval: time.Second, Log: quiet()})
	e.step(ctx)
	waitFor(t, 3*time.Second, "the first message", func() bool { return len(r.messages()) == 1 })
	r.mu.Lock()
	r.dropAfter = 0
	r.mu.Unlock()
	// Keep appending and stepping until a second connection carries a row.
	waitFor(t, 5*time.Second, "a second connection carrying rows", func() bool {
		appendRows(t, st, 1, "agent.disable")
		e.step(ctx)
		return r.connections() >= 2 && len(r.messages()) >= 2
	})
	if a := actions(t, st); len(a[store.ActionSIEMExportFailed]) > 1 {
		t.Fatalf("one dropped connection, %d failure rows", len(a[store.ActionSIEMExportFailed]))
	}
}

// Header fields are clipped to PRINTUSASCII and the structured data escaped.
func TestSyslogFields(t *testing.T) {
	if syslogField("", 10) != "-" || syslogField("a b\tc\x7f", 10) != "abc" || len(syslogField("xxxxxxxxxxxxxxxx", 5)) != 5 {
		t.Fatal("syslogField")
	}
	if sdEscape(`a"b\c]d`) != `a\"b\\c\]d` {
		t.Fatalf("sdEscape %q", sdEscape(`a"b\c]d`))
	}
	if _, err := NewSyslog(SyslogConfig{Addr: "no-port"}); err == nil {
		t.Fatal("host without a port accepted")
	}
}
