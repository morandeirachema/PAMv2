package sshexec

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Password rotation on the host (Phase 36). The rotation logs in once with the
// account's current password and keeps that connection open for the whole
// change: the new password is set over it, a fresh login proves the new one,
// and — should the new one not log in — the old one is set back over the same
// connection, so putting the host back never depends on a password nobody has
// proven. The password travels on the command's standard input, never on its
// command line, where a process listing or an audit daemon would see it.

// DefaultPasswordCommand is the command that reads `user:password` lines on
// standard input and sets each account's password.
const DefaultPasswordCommand = "chpasswd"

// PasswordSession is one connection authenticated with an account's current
// password, held across a rotation.
type PasswordSession struct {
	cfg    Config
	client *ssh.Client
	user   string
}

// OpenPasswordSession logs in to host:port as user with password and keeps
// the connection for SetPassword. Close it when the rotation is settled.
func (c Config) OpenPasswordSession(ctx context.Context, host string, port int, user, password string) (*PasswordSession, error) {
	dctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	client, err := c.dial(dctx, host, port, user, ssh.Password(password))
	if err != nil {
		return nil, err
	}
	return &PasswordSession{cfg: c, client: client, user: user}, nil
}

// SetPassword runs command (an operator's choice, DefaultPasswordCommand when
// empty) on the held connection with `user:password\n` on its standard input
// and requires exit status 0. Neither the account nor the password may hold a
// colon or a line break: chpasswd would read them as another field or line.
// The command's output is bounded and the password scrubbed from any error.
func (ps *PasswordSession) SetPassword(ctx context.Context, command, password string) error {
	if command == "" {
		command = DefaultPasswordCommand
	}
	if strings.ContainsAny(ps.user, ":\r\n") || strings.ContainsAny(password, ":\r\n") || password == "" {
		return errors.New("password change refused: the account or the password does not fit a chpasswd line")
	}
	sess, err := ps.client.NewSession()
	if err != nil {
		return fmt.Errorf("ssh session: %w", err)
	}
	defer sess.Close()
	dctx, cancel := context.WithTimeout(ctx, ps.cfg.timeout())
	defer cancel()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-dctx.Done():
			_ = sess.Close()
		case <-done:
		}
	}()
	out := &limitedBuffer{max: 4096}
	sess.Stdin = strings.NewReader(ps.user + ":" + password + "\n")
	sess.Stdout, sess.Stderr = out, out
	runErr := sess.Run(command)
	if runErr == nil {
		return nil
	}
	text := strings.TrimSpace(strings.ReplaceAll(out.String(), password, "[redacted]"))
	var ee *ssh.ExitError
	if errors.As(runErr, &ee) {
		return fmt.Errorf("%s exited %d: %s", firstWord(command), ee.ExitStatus(), text)
	}
	if dctx.Err() != nil {
		return fmt.Errorf("%s: %w", firstWord(command), dctx.Err())
	}
	return fmt.Errorf("%s failed: %w", firstWord(command), runErr)
}

// Close ends the held connection.
func (ps *PasswordSession) Close() error { return ps.client.Close() }

// CheckPassword proves password logs in as user on host:port with a fresh
// connection, and runs nothing: authentication is the whole test.
func (c Config) CheckPassword(ctx context.Context, host string, port int, user, password string) error {
	dctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	client, err := c.dial(dctx, host, port, user, ssh.Password(password))
	if err != nil {
		return err
	}
	return client.Close()
}

func firstWord(command string) string {
	if f := strings.Fields(command); len(f) > 0 {
		return f[0]
	}
	return "command"
}
