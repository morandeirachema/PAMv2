// Package sshtest runs an in-process SSH server for tests. It accepts exactly
// one user/password pair (Start) or user certificates signed by one
// certificate authority for one principal (StartCA, Phase 34), answers "exec"
// requests by echoing the command, and records every command it ran — so a
// test that gets output back has proven the client authenticated with the
// vaulted secret, or a certificate from the vaulted authority, and nothing
// else. Its password command (chpasswd, Phase 36) changes the password it
// accepts, so a rotation's round trip is proven against it, with switches
// for the ways a host can refuse or half-take a change. Imported only by
// _test.go files.
package sshtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Server is the running test sshd.
type Server struct {
	Host string
	Port int
	// HostKey is the server's public key, for host-key-pinning tests.
	HostKey  ssh.PublicKey
	mu       sync.Mutex
	ran      []string
	auths    int
	user     string
	password string
	certs    []*ssh.Certificate
	refusals []string
	// Password changes (Phase 36): the command that changes the account's
	// password, what it does, and the passwords the server refuses anyway.
	pwCommand string
	pwMode    PasswordMode
	pwGate    chan struct{}
	refused   map[string]bool
	changes   []string
}

// PasswordMode says what the password command does (Phase 36).
type PasswordMode int

const (
	// PasswordChange sets the account's password and exits 0: chpasswd.
	PasswordChange PasswordMode = iota
	// PasswordFail changes nothing and exits 1, as chpasswd without the
	// privilege to change the password does.
	PasswordFail
	// PasswordUnusable sets the new password and exits 0, but the server then
	// refuses that password at login, as a host whose PAM stack accepted the
	// change and cannot authenticate with it would: the change a rotation
	// must catch with a fresh login and put back. A password set afterwards
	// (the old one, put back) logs in normally.
	PasswordUnusable
	// PasswordStuck is PasswordUnusable, and every later change fails: the
	// old password cannot be put back, and neither logs in.
	PasswordStuck
)

// SetPasswordCommand makes command the one that changes the account's
// password (default "chpasswd"): it reads `user:password` lines on its
// standard input, as chpasswd does.
func (s *Server) SetPasswordCommand(command string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pwCommand = command
}

// SetPasswordMode chooses what the next password changes do.
func (s *Server) SetPasswordMode(m PasswordMode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pwMode = m
}

// HoldPasswordChanges makes every password change wait until the returned
// function is called, so a test can hold a rotation in flight.
func (s *Server) HoldPasswordChanges() (release func()) {
	gate := make(chan struct{})
	s.mu.Lock()
	s.pwGate = gate
	s.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { close(gate) }) }
}

// Password returns the password the account accepts now.
func (s *Server) Password() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.password
}

// PasswordChanges returns every password the command set, in order.
func (s *Server) PasswordChanges() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.changes...)
}

// changePassword is the password command: one `user:password` line per
// account on stdin; only the server's own account is known.
func (s *Server) changePassword(stdin []byte) (uint32, string) {
	s.mu.Lock()
	gate := s.pwGate
	s.mu.Unlock()
	if gate != nil {
		<-gate
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pwMode == PasswordFail {
		return 1, "chpasswd: (user " + s.user + ") pam_chauthtok() failed, error:\nAuthentication token manipulation error\n"
	}
	line := strings.TrimRight(string(stdin), "\n")
	user, pass, ok := strings.Cut(line, ":")
	if !ok || strings.Contains(line, "\n") || user != s.user || pass == "" {
		return 1, "chpasswd: line 1: unknown user or bad line\n"
	}
	s.password = pass
	s.changes = append(s.changes, pass)
	switch s.pwMode {
	case PasswordUnusable:
		s.refused[pass] = true
		s.pwMode = PasswordChange // only the change under test is unusable
	case PasswordStuck:
		s.refused[pass] = true
		s.pwMode = PasswordFail
	}
	return 0, ""
}

// Certs returns every user certificate the server accepted, in order.
func (s *Server) Certs() []*ssh.Certificate {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*ssh.Certificate(nil), s.certs...)
}

// Refusals returns why each refused certificate was refused.
func (s *Server) Refusals() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.refusals...)
}

func (s *Server) refuse(reason string) error {
	s.mu.Lock()
	s.auths++
	s.refusals = append(s.refusals, reason)
	s.mu.Unlock()
	return fmt.Errorf("denied: %s", reason)
}

// Commands returns every command the server executed.
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ran...)
}

// FailedAuths reports how many authentication attempts were refused.
func (s *Server) FailedAuths() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.auths
}

// Start listens on 127.0.0.1 and accepts only user/password. A command whose
// text begins with "exit " ends with that exit status; "big" prints 1 MiB;
// "showpw" prints the account's own password, as a careless script would, and
// "showpw bare" prints it with nothing beside it that says it is one.
//
// The account's password is the one it was started with until the password
// command (SetPasswordCommand, default "chpasswd") changes it (Phase 36).
func Start(t *testing.T, user, password string) *Server {
	t.Helper()
	s := &Server{user: user, password: password, pwCommand: "chpasswd", refused: map[string]bool{}}
	return s.listen(t, &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if c.User() == user && string(pass) == s.password && !s.refused[string(pass)] {
				return nil, nil
			}
			s.auths++
			return nil, fmt.Errorf("denied")
		},
	})
}

// StartCA listens on 127.0.0.1 and accepts only user certificates signed by
// ca that name user as a principal, inside their validity window, from an
// address their source-address option allows — what an OpenSSH host with
// TrustedUserCAKeys does. There is no password and no authorized key: a
// login proves the client held a certificate from the trusted authority.
func StartCA(t *testing.T, user string, ca ssh.PublicKey) *Server {
	t.Helper()
	s := &Server{}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool { return bytes.Equal(auth.Marshal(), ca.Marshal()) },
	}
	return s.listen(t, &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) { // #nosec G408 -- test sshd; each offered key is checked on its own, no state kept between callbacks
			cert, ok := key.(*ssh.Certificate)
			if !ok {
				return nil, s.refuse("not a certificate")
			}
			if c.User() != user {
				return nil, s.refuse("unknown user " + c.User())
			}
			perms, err := checker.Authenticate(c, key)
			if err != nil {
				return nil, s.refuse(err.Error())
			}
			if src, ok := cert.CriticalOptions["source-address"]; ok && !sourceAllowed(c.RemoteAddr(), src) {
				return nil, s.refuse("source-address " + src + " excludes " + c.RemoteAddr().String())
			}
			s.mu.Lock()
			s.certs = append(s.certs, cert)
			s.mu.Unlock()
			return perms, nil
		},
	})
}

// sourceAllowed applies a source-address list the way OpenSSH does: each
// entry an address or a CIDR, any match admits.
func sourceAllowed(addr net.Addr, list string) bool {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimSpace(e)
		if _, n, err := net.ParseCIDR(e); err == nil && n.Contains(ip) {
			return true
		}
		if p := net.ParseIP(e); p != nil && p.Equal(ip) {
			return true
		}
	}
	return false
}

func (s *Server) listen(t *testing.T, cfg *ssh.ServerConfig) *Server {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s.HostKey = signer.PublicKey()
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	s.Host = host
	s.Port, _ = strconv.Atoi(portStr)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn, cfg)
		}
	}()
	return s
}

func (s *Server) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	defer conn.Close()
	sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sconn.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for req := range creqs {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				var p struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &p)
				_ = req.Reply(true, nil)
				s.mu.Lock()
				s.ran = append(s.ran, p.Command)
				s.mu.Unlock()
				status := uint32(0)
				s.mu.Lock()
				pwCommand := s.pwCommand
				s.mu.Unlock()
				switch {
				case pwCommand != "" && p.Command == pwCommand:
					stdin, _ := io.ReadAll(io.LimitReader(ch, 4096))
					var msg string
					status, msg = s.changePassword(stdin)
					_, _ = ch.Stderr().Write([]byte(msg))
				case p.Command == "big":
					for i := 0; i < 1024; i++ {
						_, _ = ch.Write(make([]byte, 1024))
					}
				case p.Command == "showpw bare":
					_, _ = fmt.Fprintf(ch, "it is %s today\n", s.Password())
				case p.Command == "showpw":
					_, _ = fmt.Fprintf(ch, "password=%s\n", s.Password())
				case len(p.Command) > 5 && p.Command[:5] == "exit ":
					n, _ := strconv.Atoi(p.Command[5:])
					status = uint32(n) // #nosec G115 -- test helper
					_, _ = ch.Stderr().Write([]byte("failing on purpose\n"))
				default:
					_, _ = fmt.Fprintf(ch, "ran: %s\n", p.Command)
				}
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
				return
			}
		}()
	}
}
