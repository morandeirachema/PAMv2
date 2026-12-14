package program

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/clientcert/clientcerttest"
)

// The agents' door over TLS: the handshake completes with the server's
// certificate, speaks HTTP/2, and asks for a client certificate only while an
// issuer takes X.509-SVIDs. A per-connection configuration that forgot the
// certificate failed every handshake with "no certificates configured".
func TestTheAgentsDoorSpeaksTLS(t *testing.T) {
	ca := clientcerttest.NewCA(t, "door CA")
	certFile, keyFile := ca.ServerFiles(t)
	var x509Taken atomic.Bool
	tc, err := doorTLS(certFile, keyFile, x509Taken.Load)
	if err != nil {
		t.Fatal(err)
	}
	var peers atomic.Int32
	srv := newHTTPServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peers.Store(int32(len(r.TLS.PeerCertificates)))
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLSConfig = tc
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(l, certFileFor(srv, certFile), certFileFor(srv, keyFile)) }()
	t.Cleanup(func() { _ = srv.Close() })

	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	leaf := ca.Leaf(t, "spiffe-agent", "", time.Now().Add(time.Hour))
	get := func() *http.Response {
		t.Helper()
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{
			RootCAs: roots, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{leaf.TLS}}}}
		resp, err := c.Get("https://" + l.Addr().String() + "/mcp")
		if err != nil {
			t.Fatalf("the door's handshake: %v", err)
		}
		_ = resp.Body.Close()
		return resp
	}

	if resp := get(); resp.ProtoMajor != 2 {
		t.Errorf("the door spoke %s, not HTTP/2", resp.Proto)
	}
	if peers.Load() != 0 {
		t.Error("a client certificate was asked for while no issuer takes X.509-SVIDs")
	}
	x509Taken.Store(true)
	if get(); peers.Load() != 1 {
		t.Error("no client certificate was asked for while an issuer takes X.509-SVIDs")
	}
}
