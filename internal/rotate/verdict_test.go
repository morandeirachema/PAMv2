package rotate

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/winrm"
)

// Finding FT: a check that fails is drift only when the target answered and
// refused the secret. Each test asks a real listener, because the libraries
// say "refused" only in the text of an error, which an update can reword.

// listener runs serve for each connection and returns the target it stands for.
func listener(t *testing.T, protocol string, serve func(net.Conn)) store.Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return store.Target{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: protocol}
}

// off is a target nobody listens at.
func off(t *testing.T, protocol string) store.Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return store.Target{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: protocol}
}

// silent accepts a connection and never says a word.
func silent(c net.Conn) { _, _ = io.Copy(io.Discard, c) }

// hangsUp accepts a connection and ends it.
func hangsUp(c net.Conn) { _ = c.Close() }

func wantRefused(t *testing.T, what string, err error, refused bool) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: the check passed", what)
	}
	if errors.Is(err, ErrLoginRefused) != refused {
		t.Errorf("%s: refused=%v, want %v: %v", what, !refused, refused, err)
	}
}

func TestAnSSHCheckTellsARefusalFromNoAnswer(t *testing.T) {
	ctx := context.Background()
	at := func(s *sshServer) store.Target { return store.Target{Host: s.host, Port: s.port, Protocol: "ssh"} }
	key, err := GenerateSSHKey()
	if err != nil {
		t.Fatal(err)
	}
	passwords := at(startSSHServer(t, "svc", "right"))
	keys := at(startSSHServerPubkey(t, "svc", mustSigner(t).PublicKey()))
	c := SSHConnector{Timeout: time.Second}

	if err := c.Verify(ctx, passwords, "svc", "right"); err != nil {
		t.Fatalf("the right password: %v", err)
	}
	wantRefused(t, "a wrong password", c.Verify(ctx, passwords, "svc", "wrong"), true)
	wantRefused(t, "a key the account does not have", c.Verify(ctx, keys, "svc", key), true)

	wantRefused(t, "a host that is off", c.Verify(ctx, off(t, "ssh"), "svc", "right"), false)
	wantRefused(t, "a host that hangs up", c.Verify(ctx, listener(t, "ssh", hangsUp), "svc", "right"), false)
	wantRefused(t, "a host that takes no passwords", c.Verify(ctx, keys, "svc", "right"), false)
	wantRefused(t, "a key that does not read", c.Verify(ctx, passwords, "svc", "-----BEGIN PRIVATE KEY-----"), false)
	other := SSHConnector{Timeout: time.Second, HostKeyCallback: ssh.FixedHostKey(mustSigner(t).PublicKey())}
	wantRefused(t, "a host with another key", other.Verify(ctx, passwords, "svc", "right"), false)

	// The connection is up while the password is checked, and then is not.
	dies := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
		_ = m.(io.Closer).Close()
		return nil, io.EOF
	}}
	wantRefused(t, "a host that dies during the login", c.Verify(ctx, at(startSSHServerCfg(t, dies)), "svc", "right"), false)
}

// A host that accepts the connection and says nothing ends the check at its
// timeout. The library bounds the connection alone, so the check, and the
// scheduled pass that made it, waited for ever.
func TestASilentHostEndsTheSSHCheck(t *testing.T) {
	tg := listener(t, "ssh", silent)
	done := make(chan error, 2)
	c := SSHConnector{Timeout: 300 * time.Millisecond}
	go func() { done <- c.Verify(context.Background(), tg, "svc", "right") }()
	go func() { done <- c.Rotate(context.Background(), tg, "svc", "right", "next") }()
	for range 2 {
		select {
		case err := <-done:
			if err == nil || errors.Is(err, ErrLoginRefused) {
				t.Fatalf("a silent host: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a silent host still holds the connector")
		}
	}
}

// The deadline of the sign-in does not outlive it: a rotation whose command
// takes longer than the timeout's remainder is bounded by its own guard.
func TestTheSignInsDeadlineEndsWithIt(t *testing.T) {
	srv := startSSHServer(t, "svc", "right")
	cl, err := SSHConnector{Timeout: 400 * time.Millisecond}.dial(store.Target{Host: srv.host, Port: srv.port}, "svc", "right")
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	time.Sleep(600 * time.Millisecond)
	if _, err := cl.NewSession(); err != nil {
		t.Fatalf("the connection ended with the sign-in's deadline: %v", err)
	}
}

// A reset signs in with the password it replaces, so one the target refuses
// cannot be put right by it, and nothing is run on the host.
func TestARefusedPasswordIsNotResetWithItself(t *testing.T) {
	srv := startSSHServer(t, "svc", "changed-on-the-host")
	if err := (SSHConnector{}).Rotate(context.Background(), store.Target{Host: srv.host, Port: srv.port}, "svc", "vaulted", "next"); err == nil {
		t.Fatal("a rotation signed in with a password the host refuses")
	}
	if got := srv.lastStdin(); got != "" {
		t.Fatalf("the host was given %q", got)
	}
}

func TestAMySQLCheckTellsARefusalFromNoAnswer(t *testing.T) {
	ctx := context.Background()
	c := MySQLConnector{Timeout: time.Second}
	srv := mysqltest.Start(t, "app", "right")
	tg := store.Target{Host: srv.Host, Port: srv.Port, Protocol: "mysql"}
	if err := c.Verify(ctx, tg, "app", "right"); err != nil {
		t.Fatalf("the right password: %v", err)
	}
	wantRefused(t, "a wrong password", c.Verify(ctx, tg, "app", "wrong"), true)
	wantRefused(t, "a server that is off", c.Verify(ctx, off(t, "mysql"), "app", "right"), false)
	wantRefused(t, "a server that hangs up", c.Verify(ctx, listener(t, "mysql", hangsUp), "app", "right"), false)
	wantRefused(t, "a server that says nothing", c.Verify(ctx, listener(t, "mysql", silent), "app", "right"), false)
	srv.SetEmptyAfterTLS(true)
	wantRefused(t, "a server that answers with nonsense", c.Verify(ctx, tg, "app", "right"), false)
}

func TestAWinRMCheckTellsARefusalFromNoAnswer(t *testing.T) {
	ctx := context.Background()
	c := WinRMConnector{Runner: winrm.Client{Timeout: time.Second}}
	answers := func(code int) store.Target {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		t.Cleanup(srv.Close)
		host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		n, _ := strconv.Atoi(port)
		return store.Target{Host: host, Port: n, Protocol: "winrm"}
	}
	wantRefused(t, "a 401", c.Verify(ctx, answers(http.StatusUnauthorized), "svc", "wrong"), true)
	wantRefused(t, "a 500", c.Verify(ctx, answers(http.StatusInternalServerError), "svc", "right"), false)
	wantRefused(t, "a 503", c.Verify(ctx, answers(http.StatusServiceUnavailable), "svc", "right"), false)
	wantRefused(t, "a host that is off", c.Verify(ctx, off(t, "winrm"), "svc", "right"), false)
	wantRefused(t, "a host that hangs up", c.Verify(ctx, listener(t, "winrm", hangsUp), "svc", "right"), false)
	wantRefused(t, "a host that says nothing", c.Verify(ctx, listener(t, "winrm", silent), "svc", "right"), false)
	ran := WinRMConnector{Runner: &fakeRunner{exit: 5}}
	wantRefused(t, "a host that ran the command and failed it", ran.Verify(ctx, store.Target{}, "svc", "right"), false)
}

// The same on a real MySQL and a real MariaDB, in CI's mysql job: a wrong
// password is refused, and a locked account, whose password is right, is not
// called a wrong password.
func TestMySQLLiveVerdict(t *testing.T) {
	live := mysqltest.RealServer(t)
	ctx := context.Background()
	c := MySQLConnector{}
	tg := store.Target{Host: live.Host, Port: live.Port, Protocol: "mysql"}
	live.Account(t, "pamverdict", "Right-Pa55-1", "")
	if err := c.Verify(ctx, tg, "pamverdict", "Right-Pa55-1"); err != nil {
		t.Fatalf("the right password: %v", err)
	}
	wantRefused(t, "a wrong password", c.Verify(ctx, tg, "pamverdict", "Wrong-Pa55-1"), true)
	live.Admin(t, "ALTER USER 'pamverdict'@'%' ACCOUNT LOCK")
	wantRefused(t, "a locked account", c.Verify(ctx, tg, "pamverdict", "Right-Pa55-1"), false)
}
