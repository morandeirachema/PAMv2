package auditfwd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// closingReceiver reads what arrives on each connection until it has a whole
// line, reports it, and closes the connection: a collector that restarts, or
// one that ends idle connections.
func closingReceiver(t *testing.T, network string) (string, *x509.CertPool, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var pool *x509.CertPool
	if network == "tls" {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "collector"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, _ := x509.ParseCertificate(der)
		pool = x509.NewCertPool()
		pool.AddCert(cert)
		ln = tls.NewListener(ln, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var all strings.Builder
				buf := make([]byte, 4096)
				for !strings.HasSuffix(all.String(), "\n") {
					n, err := c.Read(buf)
					all.Write(buf[:n])
					if err != nil {
						break
					}
				}
				if all.Len() > 0 {
					got <- all.String()
				}
			}()
		}
	}()
	return ln.Addr().String(), pool, got
}

// A batch sent after the receiver closed the connection arrives, over TCP and
// over TLS, and Send says nothing went wrong because nothing did. Before
// finding FS was fixed the write succeeded into the closed connection, so Send
// reported a batch delivered that never arrived.
func TestABatchAfterTheReceiverClosedArrives(t *testing.T) {
	for _, network := range []string{"tcp", "tls"} {
		t.Run(network, func(t *testing.T) {
			addr, pool, got := closingReceiver(t, network)
			sink, err := NewSyslog(SyslogConfig{Network: network, Addr: addr, Format: FormatCEF, CA: pool, Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			for i := 1; i <= 4; i++ {
				action := fmt.Sprintf("batch.%d", i)
				if err := sink.Send(context.Background(), []Record{{Event: store.AuditEvent{ID: int64(i), TS: time.Now(), Actor: "alice", Action: action}}}); err != nil {
					t.Fatalf("batch %d: %v", i, err)
				}
				select {
				case line := <-got:
					if !strings.Contains(line, action) {
						t.Fatalf("batch %d arrived as %q", i, line)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("Send reported batch %d delivered, and it never arrived", i)
				}
				// The receiver closes once it has the line; wait until that
				// close has reached this end, as it has by the next batch.
				sink.mu.Lock()
				gone := sink.gone
				sink.mu.Unlock()
				select {
				case <-gone:
				case <-time.After(5 * time.Second):
					t.Fatalf("the receiver closed after batch %d and the sink did not see it", i)
				}
			}
		})
	}
}

// A connection the receiver keeps open is kept: watching it neither closes it
// nor dials another, and Close ends the watch.
func TestAnOpenConnectionIsKept(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conns := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns <- c
			go func() { _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	sink, err := NewSyslog(SyslogConfig{Network: "tcp", Addr: ln.Addr().String(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		if err := sink.Send(context.Background(), []Record{{Event: store.AuditEvent{ID: int64(i), Action: "x"}}}); err != nil {
			t.Fatal(err)
		}
		if i == 2 { // what a receiver sends back is ignored
			c := <-conns
			_, _ = c.Write([]byte("hello\n"))
			defer c.Close()
		}
	}
	if len(conns) != 0 {
		t.Fatalf("%d more connections for one receiver that never closed", len(conns))
	}
	gone := sink.gone
	if err := sink.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch outlived its connection")
	}
}
