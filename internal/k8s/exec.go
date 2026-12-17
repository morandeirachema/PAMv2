package k8s

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/coder/websocket"
)

// PAMv2's Phase 31 — a person's shell in a pod. The server's other
// operations (operations.go) and the agent broker's tools (tools.go) are one
// request each and have no path to exec; this file is the one that opens
// pods/exec, and only the SSH gateway calls it, for a person, on a token
// TokenRequest made for that session (exec sessions in the admin guide). No
// agent tool reaches ExecPod: TestNoAgentToolOpensPodsExec in the agent
// broker holds it.
//
// The stream is the API server's WebSocket remote-command protocol: each
// binary message's first byte names a channel (0 stdin, 1 stdout, 2 stderr,
// 3 the final status, 4 a terminal resize), and v5.channel.k8s.io adds 255,
// which closes one stream (stdin's end, so a command reading it can finish).
// v4.channel.k8s.io is asked for as well, for an API server that does not
// speak v5; there stdin cannot be closed alone.

// The remote-command subprotocols, newest first.
const (
	StreamProtocolV5 = "v5.channel.k8s.io"
	StreamProtocolV4 = "v4.channel.k8s.io"
)

const (
	chStdin  = 0
	chStdout = 1
	chStderr = 2
	chError  = 3
	chResize = 4
	chClose  = 255
	// maxExecFrame bounds one message from the API server: a kubelet sends
	// output in reads of 32 KiB, so a frame is a little over that.
	maxExecFrame = 1 << 20
	// maxStdinFrame cuts what a person types into messages of this size.
	maxStdinFrame = 32 << 10
)

// execUserAgent is the exec stream's User-Agent, the server's name on the
// wire beside the operations' (operationsUserAgent).
const execUserAgent = "PAMv2"

// DefaultShell is what an interactive session runs in the container.
var DefaultShell = []string{"/bin/sh"}

// PodRef names one container of one pod: what an exec session reaches.
// Container "" is the pod's default container.
type PodRef struct {
	Namespace string
	Pod       string
	Container string
}

// ParsePodRef reads "<namespace>/<pod>[/<container>]", each part by its own
// Kubernetes rule, so nothing it returns can bend a path.
func ParsePodRef(s string) (PodRef, error) {
	parts := strings.Split(s, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return PodRef{}, errors.New("k8s: a pod is named <namespace>/<pod>[/<container>]")
	}
	r := PodRef{Namespace: parts[0], Pod: parts[1]}
	if len(parts) == 3 {
		r.Container = parts[2]
	}
	switch {
	case !ValidNamespace(r.Namespace):
		return PodRef{}, errors.New("k8s: the namespace is not a valid namespace name")
	case !ValidName(r.Pod):
		return PodRef{}, errors.New("k8s: the pod is not a valid pod name")
	case len(parts) == 3 && !ValidContainer(r.Container):
		return PodRef{}, errors.New("k8s: the container is not a valid container name")
	}
	return r, nil
}

// ParsePodLogin reads the account part of a pod login at the SSH gateway
// (PAMv2's Phase 31): "<namespace>/<pod>[/<container>]", optionally followed
// by "@<minter>", the username of the k8s_token_request credential the
// session's token is minted with (a target may hold several: its exec
// sessions' and the agent broker's own). A pod reference never holds an "@",
// so the first one ends it; what follows, whatever it holds, names the
// credential.
func ParsePodLogin(s string) (PodRef, string, error) {
	ref, minter, named := strings.Cut(s, "@")
	if named && minter == "" {
		return PodRef{}, "", errors.New("k8s: a pod login names its credential after the @, or has no @")
	}
	r, err := ParsePodRef(ref)
	if err != nil {
		return PodRef{}, "", err
	}
	return r, minter, nil
}

// String is the reference as ParsePodRef reads it.
func (r PodRef) String() string {
	if r.Container == "" {
		return r.Namespace + "/" + r.Pod
	}
	return r.Namespace + "/" + r.Pod + "/" + r.Container
}

// ExecCommand renders the canonical `kubectl exec …` line of an exec in pod:
// what command control's deny and allow patterns and the restriction rules
// match (subprotocol kubernetes), what the audit row records and what a
// supervisor sees, in the vocabulary of the brokered operations' Command().
// command is what runs in the container: the shell, or the person's command
// as they typed it.
func ExecCommand(pod PodRef, tty bool, command string) string {
	var b strings.Builder
	b.WriteString("kubectl exec ")
	if tty {
		b.WriteString("-it ")
	} else {
		b.WriteString("-i ")
	}
	b.WriteString(pod.Pod)
	if pod.Container != "" {
		b.WriteString(" -c " + pod.Container)
	}
	b.WriteString(" -n " + pod.Namespace + " -- " + command)
	return b.String()
}

// ExecOptions is one exec: the container, the command and whether it has a
// terminal. Stdin is always open: a session's keystrokes, or a command's
// input, go to it.
type ExecOptions struct {
	Pod     PodRef
	Command []string
	TTY     bool
}

// ExecStream is an open pods/exec. Read Stdout and Stderr to their end, at
// the same time, as an os/exec pipe is read (a terminal's stream has no
// Stderr: it reads as ended at once); write stdin with Write, then Wait for
// the exit code. Close ends it at any time.
type ExecStream struct {
	ws       *websocket.Conn
	protocol string
	ctx      context.Context
	cancel   context.CancelFunc

	stdoutR, stderrR *io.PipeReader
	stdoutW, stderrW *io.PipeWriter

	wmu  sync.Mutex
	done chan struct{}

	mu     sync.Mutex
	exit   int
	status bool
	err    error
}

// Protocol is the subprotocol the API server chose.
func (s *ExecStream) Protocol() string { return s.protocol }

// Stdout is the command's standard output (with a terminal, everything).
func (s *ExecStream) Stdout() io.Reader { return s.stdoutR }

// Stderr is the command's standard error; with a terminal it is empty.
func (s *ExecStream) Stderr() io.Reader { return s.stderrR }

// ExecPod opens pods/exec on the pod o names, as the client's bearer. The
// path is built from the reference's checked parts and the command rides as
// query parameters, as kubectl sends them; the request goes to the one API
// server, under its CA, with no proxy and no redirect followed (the client's
// own transport). A refusal before the upgrade is a *StatusError.
func (c *Client) ExecPod(ctx context.Context, o ExecOptions) (*ExecStream, error) {
	if !ValidNamespace(o.Pod.Namespace) || !ValidName(o.Pod.Pod) || (o.Pod.Container != "" && !ValidContainer(o.Pod.Container)) || len(o.Command) == 0 {
		return nil, errors.New("k8s: exec: not a namespace, pod, container and command")
	}
	q := url.Values{}
	for _, a := range o.Command {
		q.Add("command", a)
	}
	if o.Pod.Container != "" {
		q.Set("container", o.Pod.Container)
	}
	q.Set("stdin", "true")
	q.Set("stdout", "true")
	if o.TTY {
		q.Set("tty", "true")
	} else {
		q.Set("stderr", "true")
	}
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	path := core.path(o.Pod.Namespace, "pods", o.Pod.Pod, "exec")
	u := *c.base
	u.RawPath = path
	if u.Path, err = url.PathUnescape(path); err != nil {
		return nil, errors.New("k8s: malformed API path")
	}
	u.RawQuery = q.Encode()
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+tok)
	hdr.Set("User-Agent", execUserAgent)
	// The handshake checks the server's Sec-WebSocket-Accept, a SHA-1 of the
	// key sent (RFC 6455): framing, not security, so it runs outside the FIPS
	// build's enforcement (docs/FIPS.md), as the server's own WebSocket doors
	// accept (api.acceptWebSocket). The TLS under it still negotiates only
	// what that build's crypto/tls allows; the stream is read and written
	// after, under enforcement.
	var ws *websocket.Conn
	var resp *http.Response
	opts := &websocket.DialOptions{HTTPClient: c.hc, HTTPHeader: hdr, Subprotocols: []string{StreamProtocolV5, StreamProtocolV4}}
	fips140.WithoutEnforcement(func() { ws, resp, err = websocket.Dial(ctx, u.String(), opts) })
	if err != nil {
		if resp != nil {
			if resp.StatusCode >= 300 && resp.StatusCode < 400 {
				return nil, ErrRedirect
			}
			if resp.StatusCode != http.StatusSwitchingProtocols {
				var body []byte
				if resp.Body != nil {
					body, _ = io.ReadAll(io.LimitReader(resp.Body, 1024))
				}
				return nil, statusError(resp.StatusCode, body)
			}
		}
		return nil, fmt.Errorf("k8s: exec: %w", unwrapURLError(err))
	}
	proto := ws.Subprotocol()
	if proto != StreamProtocolV5 && proto != StreamProtocolV4 {
		_ = ws.Close(websocket.StatusProtocolError, "unsupported subprotocol")
		return nil, fmt.Errorf("k8s: exec: the API server chose subprotocol %q", clip(proto, 64))
	}
	ws.SetReadLimit(maxExecFrame)
	sctx, cancel := context.WithCancel(context.Background())
	s := &ExecStream{ws: ws, protocol: proto, ctx: sctx, cancel: cancel, done: make(chan struct{})}
	s.stdoutR, s.stdoutW = io.Pipe()
	s.stderrR, s.stderrW = io.Pipe()
	if o.TTY {
		_ = s.stderrW.Close() // a terminal has one stream
	}
	go s.readLoop()
	return s, nil
}

// readLoop demultiplexes the API server's messages until the stream ends.
func (s *ExecStream) readLoop() {
	defer close(s.done)
	var rerr error
	for {
		_, data, err := s.ws.Read(s.ctx)
		if err != nil {
			rerr = err
			break
		}
		if len(data) == 0 {
			continue
		}
		payload := data[1:]
		switch data[0] {
		case chStdout:
			if len(payload) > 0 {
				_, _ = s.stdoutW.Write(payload)
			}
		case chStderr:
			if len(payload) > 0 {
				_, _ = s.stderrW.Write(payload)
			}
		case chError:
			s.setStatus(payload)
		}
	}
	_ = s.stdoutW.Close()
	_ = s.stderrW.Close()
	s.mu.Lock()
	if !s.status && s.err == nil {
		// Closed here, cut, or closed by the server before it said how the
		// command ended: there is no exit code to report.
		s.err = fmt.Errorf("k8s: exec: the stream ended without a status: %w", rerr)
	}
	s.mu.Unlock()
}

// setStatus reads the final metav1.Status the API server sends on the error
// channel: Success, a NonZeroExitCode with the code among its causes, or a
// failure, which is an error.
func (s *ExecStream) setStatus(b []byte) {
	var st struct {
		Status  string `json:"status"`
		Reason  string `json:"reason"`
		Message string `json:"message"`
		Details struct {
			Causes []struct {
				Reason  string `json:"reason"`
				Message string `json:"message"`
			} `json:"causes"`
		} `json:"details"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status {
		return
	}
	s.status = true
	if json.Unmarshal(b, &st) != nil {
		s.err = errors.New("k8s: exec: an unreadable status")
		return
	}
	switch {
	case st.Status == "Success":
		s.exit = 0
	case st.Reason == "NonZeroExitCode":
		s.exit = 1
		for _, c := range st.Details.Causes {
			if c.Reason == "ExitCode" {
				if n, err := strconv.Atoi(c.Message); err == nil && n >= 0 && n < 256 {
					s.exit = n
				}
			}
		}
	default:
		s.err = fmt.Errorf("k8s: exec: %s", clip(firstNonEmpty(st.Message, st.Reason, "failed"), 200))
	}
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

// Write sends p to the command's stdin.
func (s *ExecStream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := min(len(p), maxStdinFrame)
		if err := s.send(chStdin, p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// CloseStdin ends the command's stdin, so one that reads it to its end can
// finish. Only v5 can say so; on v4 it is a no-op.
func (s *ExecStream) CloseStdin() error {
	if s.protocol != StreamProtocolV5 {
		return nil
	}
	return s.send(chClose, []byte{chStdin})
}

// Resize tells the terminal its size.
func (s *ExecStream) Resize(width, height uint16) error {
	b, _ := json.Marshal(struct {
		Width  uint16 `json:"Width"`
		Height uint16 `json:"Height"`
	}{width, height})
	return s.send(chResize, b)
}

func (s *ExecStream) send(ch byte, p []byte) error {
	msg := make([]byte, 0, len(p)+1)
	msg = append(msg, ch)
	msg = append(msg, p...)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.ws.Write(s.ctx, websocket.MessageBinary, msg)
}

// Wait blocks until the stream has ended and returns the command's exit
// code; an error is a stream that ended without one, or a failure status.
func (s *ExecStream) Wait() (int, error) {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exit, s.err
}

// Done is closed when the stream has ended.
func (s *ExecStream) Done() <-chan struct{} { return s.done }

// Close ends the stream: the API server closes the exec, and the readers
// see their end.
func (s *ExecStream) Close() error {
	err := s.ws.Close(websocket.StatusNormalClosure, "")
	s.cancel()
	_ = s.stdoutR.Close()
	_ = s.stderrR.Close()
	return err
}
