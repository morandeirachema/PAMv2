// Package sshexec is the ssh_exec tool's primitive: one non-interactive command
// on a machine, authenticated with a credential the caller opened just in time.
// It is one-shot by design — no PTY, no shell, no port forwarding, no
// subsystem — so what runs is exactly the command policy allowed, and the
// output is bounded so a permitted `cat` of a huge file cannot exhaust the
// broker or flood a model's context.
package sshexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/fips"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// DefaultMaxOutput bounds the combined stdout+stderr kept from one command.
const DefaultMaxOutput = 4 << 20

// Config holds the connector settings.
type Config struct {
	// Timeout bounds the dial and the command together (default 15s).
	Timeout time.Duration
	// HostKeyCallback pins the target's host key. nil accepts any key, which
	// main logs loudly; production sets a known_hosts callback.
	HostKeyCallback ssh.HostKeyCallback
	// MaxOutput caps the bytes kept (default DefaultMaxOutput).
	MaxOutput int
	// CertTTL is how long a per-call user certificate is valid for (default
	// DefaultCertTTL), counted from the moment it is signed (Phase 34).
	CertTTL time.Duration
	// CertSourceAddress, when set, is written into every certificate as the
	// source-address critical option: comma-separated addresses or CIDRs the
	// host accepts it from. Empty omits the option.
	CertSourceAddress string
	// Now is the signing clock; nil is time.Now. Tests move it.
	Now func() time.Time
}

// Result is a command's outcome. A non-zero exit is a result, not an error;
// only dial, authentication and transport failures return an error.
type Result struct {
	Output    string
	ExitCode  int
	Truncated bool
}

func (c Config) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 15 * time.Second
	}
	return c.Timeout
}

func (c Config) maxOutput() int {
	if c.MaxOutput <= 0 {
		return DefaultMaxOutput
	}
	return c.MaxOutput
}

// authMethod picks public-key auth when the secret is a PEM private key (an
// ssh_key credential) and password auth otherwise.
func authMethod(secret string) (ssh.AuthMethod, error) {
	if strings.Contains(secret, "PRIVATE KEY") {
		signer, err := ssh.ParsePrivateKey([]byte(secret))
		if err != nil {
			return nil, fmt.Errorf("parse ssh key: %w", err)
		}
		return ssh.PublicKeys(signer), nil
	}
	return ssh.Password(secret), nil
}

// Exec runs command on host:port as user with secret. The caller's context
// cancels the run (a kill from the console) and the configured timeout bounds
// it; both close the session so a wedged target cannot hold a goroutine.
func (c Config) Exec(ctx context.Context, host string, port int, user, secret, command string) (Result, error) {
	auth, err := authMethod(secret)
	if err != nil {
		return Result{}, err
	}
	return c.run(ctx, host, port, user, auth, command)
}

// run dials, authenticates with auth and runs command: the one path both a
// vaulted secret (Exec) and a per-call certificate (ExecCert) take.
func (c Config) run(ctx context.Context, host string, port int, user string, auth ssh.AuthMethod, command string) (Result, error) {
	dctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	client, err := c.dial(dctx, host, port, user, auth)
	if err != nil {
		return Result{}, err
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return Result{}, fmt.Errorf("ssh session: %w", err)
	}
	defer sess.Close()

	// The guard: close the session on cancellation or timeout, and stop
	// watching when the command finishes on its own.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-dctx.Done():
			_ = sess.Close()
		case <-done:
		}
	}()

	out := &limitedBuffer{max: c.maxOutput()}
	sess.Stdout, sess.Stderr = out, out
	runErr := sess.Run(command)
	res := Result{Output: out.String(), Truncated: out.truncated}
	if runErr != nil {
		var ee *ssh.ExitError
		if errors.As(runErr, &ee) {
			res.ExitCode = ee.ExitStatus()
			return res, nil
		}
		if dctx.Err() != nil {
			return res, fmt.Errorf("ssh exec: %w", dctx.Err())
		}
		return res, fmt.Errorf("ssh exec failed: %w", runErr)
	}
	return res, nil
}

// dial connects to host:port and authenticates as user with auth, pinning the
// host key: the one way every leg (a command, a certificate, a rotation)
// reaches a host. ctx bounds the TCP dial; the handshake is bounded by the
// connector timeout.
func (c Config) dial(ctx context.Context, host string, port int, user string, auth ssh.AuthMethod) (*ssh.Client, error) {
	hk := c.HostKeyCallback
	if hk == nil {
		hk = ssh.InsecureIgnoreHostKey() // #nosec G106 -- documented trust-any default; pin with PAM_SSH_KNOWN_HOSTS
	}
	cfg := &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: hk, Timeout: c.timeout()}
	fips.SSH(&cfg.Config) // approved algorithms in the FIPS build (PAMv2's Phase 22)
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ssh auth failed: %w", err)
	}
	return ssh.NewClient(cc, chans, reqs), nil
}

// limitedBuffer keeps at most max bytes and remembers that it dropped some.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

// Write keeps what fits and REPORTS the whole slice as written: an io.Writer
// that returns fewer bytes than it was given makes io.Copy fail with a short
// write, which would turn a capped result into a transport error.
func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	room := b.max - b.buf.Len()
	if room <= 0 {
		b.truncated = true
		return n, nil
	}
	if len(p) > room {
		b.truncated = true
		p = p[:room]
	}
	b.buf.Write(p)
	return n, nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var _ io.Writer = (*limitedBuffer)(nil)
