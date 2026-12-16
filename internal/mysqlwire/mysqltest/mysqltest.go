// Package mysqltest is a MySQL server in process (PAMv2's Phase 29), for the
// gateway's, the rotation's and the agents' tests: TLS always, and one account
// whose password it checks the way a real server does, by the plugin's
// scramble, so a test that signs in proves the password was the one vaulted.
// It answers what those tests send and records every statement. A real MySQL
// is the CI job's.
package mysqltest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/mysqlwire"
)

// Server is the fake.
type Server struct {
	Addr string
	Host string
	Port int
	User string
	mu   sync.Mutex
	// plugin is the plugin it asks for: caching_sha2_password unless set.
	plugin string
	// fullAuth makes caching_sha2_password ask for the password itself, as a
	// real server does when its cache is cold.
	fullAuth bool
	// refuseAlter is "replace" (ALTER USER … REPLACE is a syntax error, as
	// on MariaDB) or "all" (every ALTER USER is), each answered with the
	// statement echoed, as a real server's 1064 does.
	refuseAlter string
	// emptyAfterTLS sends an empty packet where the sign-in's answer goes.
	emptyAfterTLS bool
	password      string
	queries       []string
	signIns       int
	refused       int
	nextStmt      uint32
}

// Start runs the fake until the test ends, for one account.
func Start(t *testing.T, user, password string) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	a := ln.Addr().(*net.TCPAddr)
	s := &Server{Addr: a.String(), Host: "127.0.0.1", Port: a.Port, User: user, password: password, nextStmt: 1}
	cert := selfSigned(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cert)
		}
	}()
	return s
}

// SetPlugin makes the server ask for plugin (mysql_native_password).
func (s *Server) SetPlugin(plugin string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.plugin = plugin
}

// SetFullAuth makes caching_sha2_password ask for the password itself, as a
// real server does when its cache is cold.
func (s *Server) SetFullAuth(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fullAuth = on
}

// SetRefuseAlter makes ALTER USER a syntax error: "replace" only with a
// REPLACE clause, "all" always, "" never.
func (s *Server) SetRefuseAlter(mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuseAlter = mode
}

// SetEmptyAfterTLS makes the server answer a sign-in with an empty packet.
func (s *Server) SetEmptyAfterTLS(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emptyAfterTLS = on
}

// Password is the account's password now (a rotation changes it).
func (s *Server) Password() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.password
}

// Queries is every statement the server was sent, in order.
func (s *Server) Queries() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.queries...)
}

// SignIns counts the sign-ins it accepted, and Refused those it did not.
func (s *Server) SignIns() (accepted, refused int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signIns, s.refused
}

func (s *Server) serve(nc net.Conn, cert tls.Certificate) {
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(30 * time.Second))
	c := mysqlwire.NewConn(nc)
	nonce := make([]byte, 20)
	_, _ = rand.Read(nonce)
	for i := range nonce {
		nonce[i] = nonce[i]%94 + 33 // printable, as a real server's
	}
	s.mu.Lock()
	plugin, fullAuth := s.plugin, s.fullAuth
	s.mu.Unlock()
	if plugin == "" {
		plugin = mysqlwire.CachingSHA2
	}
	caps := uint32(0xffffffff) &^ (mysqlwire.ClientCompress | mysqlwire.ClientZstdCompression | mysqlwire.ClientQueryAttributes | mysqlwire.ClientOptionalResultsetMetadata)
	hs := &mysqlwire.Handshake{ServerVersion: "8.4.0-pamv2-test", ConnectionID: 7, Nonce: nonce, Capabilities: caps, Charset: 255, Status: 2, Plugin: plugin}
	if err := c.WritePacket(hs.Encode()); err != nil {
		return
	}
	p, err := c.ReadPacket()
	if err != nil {
		return
	}
	rsp, err := mysqlwire.ParseResponse(p)
	if err != nil {
		return
	}
	if !rsp.SSLRequest {
		_ = c.WritePacket(mysqlwire.Err(3159, "08004", "Connections using insecure transport are prohibited"))
		return
	}
	tconn := tls.Server(c.Stream(), &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err := tconn.Handshake(); err != nil {
		return
	}
	seq := c.Seq
	c = mysqlwire.NewConn(tconn)
	c.Seq = seq
	if p, err = c.ReadPacket(); err != nil {
		return
	}
	if rsp, err = mysqlwire.ParseResponse(p); err != nil {
		return
	}
	s.mu.Lock()
	empty := s.emptyAfterTLS
	s.mu.Unlock()
	if empty {
		_ = c.WritePacket(nil)
		return
	}
	auth := rsp.AuthData
	if rsp.Plugin != plugin {
		if err := c.WritePacket(mysqlwire.AuthSwitch(plugin, nonce)); err != nil {
			return
		}
		if auth, err = c.ReadPacket(); err != nil {
			return
		}
	}
	pw := s.Password()
	ok := rsp.User == s.User
	switch plugin {
	case mysqlwire.NativeSHA1:
		ok = ok && mysqlwire.CheckNative(pw, nonce, auth)
	default:
		if fullAuth {
			if err := c.WritePacket(mysqlwire.FullAuth()); err != nil {
				return
			}
			clear, err := c.ReadPacket()
			if err != nil {
				return
			}
			ok = ok && strings.TrimRight(string(clear), "\x00") == pw
		} else {
			ok = ok && mysqlwire.CheckSHA2(pw, nonce, auth)
			if ok {
				if err := c.WritePacket(mysqlwire.FastAuthOK()); err != nil {
					return
				}
			}
		}
	}
	s.mu.Lock()
	if ok {
		s.signIns++
	} else {
		s.refused++
	}
	s.mu.Unlock()
	if !ok {
		_ = c.WritePacket(mysqlwire.Err(1045, "28000", "Access denied for user '"+rsp.User+"'"))
		return
	}
	if err := c.WritePacket(mysqlwire.OK()); err != nil {
		return
	}
	_ = nc.SetDeadline(time.Time{})
	s.commands(c, rsp.Capabilities)
}

var alterUser = regexp.MustCompile(`(?i)^ALTER USER .* IDENTIFIED BY '((?:[^']|'')*)'`)

func (s *Server) commands(c *mysqlwire.Conn, caps uint32) {
	readOnly := false
	for {
		p, err := c.ReadPacket()
		if err != nil || len(p) == 0 {
			return
		}
		switch p[0] {
		case mysqlwire.ComQuit:
			return
		case mysqlwire.ComPing, mysqlwire.ComInitDB, mysqlwire.ComResetConnection, mysqlwire.ComStmtClose:
			if p[0] == mysqlwire.ComStmtClose {
				continue // no answer
			}
			_ = c.WritePacket(mysqlwire.OK())
		case mysqlwire.ComStmtPrepare:
			s.record("PREPARE " + string(p[1:]))
			s.mu.Lock()
			id := s.nextStmt
			s.nextStmt++
			s.mu.Unlock()
			b := []byte{0x00}
			b = binary.LittleEndian.AppendUint32(b, id)
			b = append(b, 0, 0, 0, 0, 0, 0, 0) // no columns, no params, filler, no warnings
			_ = c.WritePacket(b)
		case mysqlwire.ComStmtExecute:
			s.record("EXECUTE " + itoa(binary.LittleEndian.Uint32(p[1:5])))
			_ = c.WritePacket(mysqlwire.OK())
		case mysqlwire.ComQuery:
			sql := strings.TrimSpace(string(p[1:]))
			s.record(sql)
			upper := strings.ToUpper(sql)
			switch {
			case strings.Contains(strings.TrimRight(sql, "; "), ";") && caps&mysqlwire.ClientMultiStatements == 0:
				_ = c.WritePacket(mysqlwire.Err(1064, "42000", "You have an error in your SQL syntax"))
			case alterUser.MatchString(sql) && s.alterRefused(sql):
				_ = c.WritePacket(mysqlwire.Err(1064, "42000", "You have an error in your SQL syntax; check the manual near '"+sql[strings.Index(sql, "IDENTIFIED"):]+"' at line 1"))
			case alterUser.MatchString(sql):
				m := alterUser.FindStringSubmatch(sql)
				s.mu.Lock()
				s.password = strings.ReplaceAll(m[1], "''", "'")
				s.mu.Unlock()
				_ = c.WritePacket(mysqlwire.OK())
			case strings.HasPrefix(upper, "START TRANSACTION READ ONLY"):
				readOnly = true
				_ = c.WritePacket(mysqlwire.OK())
			case upper == "ROLLBACK" || upper == "COMMIT":
				readOnly = false
				_ = c.WritePacket(mysqlwire.OK())
			case strings.HasPrefix(upper, "SELECT"):
				s.rows(c, caps, sql)
			case readOnly:
				_ = c.WritePacket(mysqlwire.Err(1792, "25006", "Cannot execute statement in a READ ONLY transaction."))
			default:
				_ = c.WritePacket([]byte{0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00}) // one row affected
			}
		default:
			_ = c.WritePacket(mysqlwire.Err(1047, "08S01", "Unknown command"))
		}
	}
}

// rows answers a SELECT with one column, "v", and two rows: the statement
// itself and a NULL.
func (s *Server) rows(c *mysqlwire.Conn, caps uint32, sql string) {
	_ = c.WritePacket(mysqlwire.PutLenenc(nil, 1))
	col := []byte{}
	for _, f := range []string{"def", "", "", "", "v", "v"} {
		col = mysqlwire.PutLenencString(col, f)
	}
	col = append(col, 0x0c, 0xff, 0, 0xff, 0xff, 0, 0, 0xfd, 0, 0, 0, 0, 0)
	_ = c.WritePacket(col)
	if caps&mysqlwire.ClientDeprecateEOF == 0 {
		_ = c.WritePacket([]byte{0xfe, 0, 0, 2, 0})
	}
	_ = c.WritePacket(mysqlwire.PutLenencString(nil, sql))
	_ = c.WritePacket([]byte{0xfb})
	if caps&mysqlwire.ClientDeprecateEOF != 0 {
		_ = c.WritePacket([]byte{0xfe, 0, 0, 2, 0, 0, 0})
	} else {
		_ = c.WritePacket([]byte{0xfe, 0, 0, 2, 0})
	}
}

func (s *Server) alterRefused(sql string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refuseAlter == "all" || (s.refuseAlter == "replace" && strings.Contains(sql, " REPLACE "))
}

func (s *Server) record(q string) {
	s.mu.Lock()
	s.queries = append(s.queries, q)
	s.mu.Unlock()
}

func itoa(n uint32) string {
	b := []byte{}
	for {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
		if n == 0 {
			return string(b)
		}
	}
}

// SelfSigned is a throwaway certificate for 127.0.0.1 and localhost.
func SelfSigned(t *testing.T) tls.Certificate { return selfSigned(t) }

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mysqltest"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
