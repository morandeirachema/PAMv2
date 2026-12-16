// Package sshdtest runs a real OpenSSH server for a test (PAMv2's Phase 27):
// sshd, unprivileged, on a loopback port, trusting one certificate authority
// and nothing else. It proves that a certificate PAMv2 signed is one OpenSSH
// accepts, which a check in Go of a Go signature cannot.
//
// PAM_TEST_SSHD names the sshd binary; without it the test is skipped. The
// server runs as the user running the test, so the principal it accepts is
// that user's name.
package sshdtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/fips"
)

// Server is a running sshd.
type Server struct {
	Addr string
	// User is the one principal the server accepts: the test's own user.
	User string
	logf string
}

// Start runs sshd trusting ca as its only user certificate authority. It is
// stopped when the test ends.
func Start(t *testing.T, ca ssh.PublicKey) *Server {
	t.Helper()
	bin := os.Getenv("PAM_TEST_SSHD")
	if bin == "" {
		t.Skip("PAM_TEST_SSHD not set: no real OpenSSH server to prove the certificate against")
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(hostPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hostKey := write("host_ed25519", pem.EncodeToMemory(block))
	caFile := write("trusted_ca.pub", ssh.MarshalAuthorizedKey(ca))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	cfg := write("sshd_config", []byte(fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile %s
TrustedUserCAKeys %s
AuthorizedKeysFile none
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
StrictModes no
UsePAM no
LogLevel VERBOSE
`, port, hostKey, filepath.Join(dir, "sshd.pid"), caFile)))
	logf := filepath.Join(dir, "sshd.log")
	cmd := exec.Command(bin, "-D", "-f", cfg, "-E", logf)                            // #nosec G204 G702 -- the test's own sshd, named by PAM_TEST_SSHD
	if out, err := exec.Command(bin, "-t", "-f", cfg).CombinedOutput(); err != nil { // #nosec G204 G702 -- as above
		t.Fatalf("sshd refuses its configuration: %v\n%s", err, out)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting sshd: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	s := &Server{Addr: fmt.Sprintf("127.0.0.1:%d", port), User: u.Username, logf: logf}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", s.Addr, time.Second); err == nil {
			c.Close()
			return s
		}
	}
	t.Fatalf("sshd did not listen:\n%s", s.Log())
	return nil
}

// Log is what sshd wrote, for a failure's message.
func (s *Server) Log() string {
	b, _ := os.ReadFile(s.logf)
	return string(b)
}

// Login signs in with signer (a certificate signer) and runs one command,
// returning its output. An error is OpenSSH's refusal.
func (s *Server) Login(signer ssh.Signer, command string) (string, error) {
	// Through fips.Client, as every SSH client PAMv2 builds: in the FIPS
	// build its key exchange is one the module allows.
	c, err := ssh.Dial("tcp", s.Addr, fips.Client(&ssh.ClientConfig{
		User:            s.User,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // #nosec G106 -- the test's own throwaway sshd on loopback
		Timeout:         10 * time.Second,
	}))
	if err != nil {
		return "", err
	}
	defer c.Close()
	sess, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	out, err := sess.CombinedOutput(command)
	return strings.TrimSpace(string(out)), err
}
