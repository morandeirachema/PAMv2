// Package radiustest is an in-process RADIUS server for tests: it verifies an
// Access-Request the way a real server does (recovers the PAP password under
// the shared secret), applies a scripted Policy, and signs its answer with the
// Response Authenticator. The client and the login paths built on it are
// proven against the protocol rather than against a mock of themselves.
//
// By default it behaves as a server patched for CVE-2024-3596 does: it drops a
// request that carries no valid Message-Authenticator, and puts one first in
// every answer. Legacy turns both off, which makes it the server a forged
// answer looks like it came from: a valid Response Authenticator and nothing
// keyed by the secret alone.
package radiustest

import (
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- the protocol's own primitive (RFC 2865)
	"crypto/subtle"
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

// Packet codes and attribute types (RFC 2865).
const (
	CodeAccessRequest   = 1
	CodeAccessAccept    = 2
	CodeAccessReject    = 3
	CodeAccessChallenge = 11

	AttrUserName     = 1
	AttrUserPassword = 2
	AttrReplyMessage = 18
	AttrState        = 24
	AttrClass        = 25
	// AttrMessageAuthenticator is RFC 2869 §5.14: HMAC-MD5 of the packet under
	// the shared secret, computed with its own sixteen bytes as zeros.
	AttrMessageAuthenticator = 80
)

// Attr is one attribute of a scripted answer.
type Attr struct {
	Type  byte
	Value string
}

// Policy decides the answer from the recovered username, password and State.
type Policy func(user, pass string, state []byte) (code byte, attrs []Attr)

// Server is the fake.
type Server struct {
	conn     *net.UDPConn
	secret   []byte
	policy   Policy
	Requests atomic.Int32
	// Drop silently ignores that many requests first (retransmission tests).
	Drop atomic.Int32
	// BadSecret signs answers with the wrong secret (verification tests).
	BadSecret atomic.Bool
	// Legacy makes it a server from before CVE-2024-3596: a request needs no
	// Message-Authenticator and no answer carries one.
	Legacy atomic.Bool
	// BadMessageAuth puts a wrong Message-Authenticator in each answer, under a
	// correct Response Authenticator.
	BadMessageAuth atomic.Bool
	// Unsigned counts requests dropped for a missing or wrong Message-Authenticator.
	Unsigned atomic.Int32
}

// New binds a loopback UDP port; Start begins serving. Two steps so a test can
// set Drop/BadSecret before the goroutine reads them.
func New(t testing.TB, secret string, policy Policy) *Server {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{conn: pc, secret: []byte(secret), policy: policy}
	t.Cleanup(func() { pc.Close() })
	return s
}

// Start begins serving and returns the server for chaining.
func (s *Server) Start() *Server { go s.serve(); return s }

// Addr is the host:port to point a client at.
func (s *Server) Addr() string { return s.conn.LocalAddr().String() }

func (s *Server) serve() {
	buf := make([]byte, 4096)
	for {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		s.Requests.Add(1)
		if s.Drop.Load() > 0 {
			s.Drop.Add(-1)
			continue
		}
		req := append([]byte(nil), buf[:n]...)
		if len(req) < 20 || req[0] != CodeAccessRequest {
			continue
		}
		var reqAuth [16]byte
		copy(reqAuth[:], req[4:20])
		if !s.Legacy.Load() && !requestSigned(req, s.secret) {
			s.Unsigned.Add(1)
			continue // a patched server drops it; the client sees silence
		}
		var user, hidden string
		var state []byte
		attrs := req[20:]
		for len(attrs) >= 2 {
			l := int(attrs[1])
			if l < 2 || l > len(attrs) {
				break
			}
			switch attrs[0] {
			case AttrUserName:
				user = string(attrs[2:l])
			case AttrUserPassword:
				hidden = string(attrs[2:l])
			case AttrState:
				state = append(state, attrs[2:l]...)
			}
			attrs = attrs[l:]
		}
		pass := strings.TrimRight(string(Unhide([]byte(hidden), s.secret, reqAuth)), "\x00")
		code, out := s.policy(user, pass, state)
		resp := make([]byte, 20)
		resp[0], resp[1] = code, req[1]
		signed := !s.Legacy.Load()
		if signed {
			// First, as the fix for CVE-2024-3596 asks of a server.
			resp = append(resp, AttrMessageAuthenticator, 18)
			resp = append(resp, make([]byte, 16)...)
		}
		for _, a := range out {
			resp = append(resp, a.Type, byte(2+len(a.Value)))
			resp = append(resp, a.Value...)
		}
		binary.BigEndian.PutUint16(resp[2:4], uint16(len(resp))) // #nosec G115 -- test answers are small
		secret := s.secret
		if s.BadSecret.Load() {
			secret = []byte("wrong")
		}
		if signed {
			// RFC 2869 §5.14: over the answer with the REQUEST's authenticator in
			// the header and zeros in the attribute, before the Response
			// Authenticator is computed over the finished packet.
			mac := hmac.New(md5.New, secret)
			mac.Write(resp[:4])
			mac.Write(reqAuth[:])
			mac.Write(resp[20:])
			sum := mac.Sum(nil)
			if s.BadMessageAuth.Load() {
				sum[0] ^= 0xff
			}
			copy(resp[22:38], sum)
		}
		h := md5.New() // #nosec G401 -- RFC 2865 §3 Response Authenticator
		h.Write(resp[:4])
		h.Write(reqAuth[:])
		h.Write(resp[20:])
		h.Write(secret)
		copy(resp[4:20], h.Sum(nil))
		_, _ = s.conn.WriteToUDP(resp, from)
	}
}

// Unhide inverts RFC 2865 §5.2 password hiding: each 16-byte block is XORed
// with MD5(secret + previous HIDDEN block), the first "previous" being the
// Request Authenticator.
func Unhide(hidden, secret []byte, auth [16]byte) []byte {
	out := make([]byte, len(hidden))
	prev := auth[:]
	for i := 0; i+16 <= len(hidden); i += 16 {
		h := md5.New() // #nosec G401
		h.Write(secret)
		h.Write(prev)
		block := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] = hidden[i+j] ^ block[j]
		}
		prev = hidden[i : i+16]
	}
	return out
}

// requestSigned reports whether an Access-Request carries exactly one
// Message-Authenticator and it is the HMAC-MD5 of the request under secret.
func requestSigned(req, secret []byte) bool {
	at := -1
	for off := 20; off+2 <= len(req); {
		l := int(req[off+1])
		if l < 2 || off+l > len(req) {
			return false
		}
		if req[off] == AttrMessageAuthenticator {
			if l != 18 || at >= 0 {
				return false
			}
			at = off + 2
		}
		off += l
	}
	if at < 0 {
		return false
	}
	mac := hmac.New(md5.New, secret)
	mac.Write(req[:at])
	mac.Write(make([]byte, 16))
	mac.Write(req[at+16:])
	return subtle.ConstantTimeCompare(mac.Sum(nil), req[at:at+16]) == 1
}
