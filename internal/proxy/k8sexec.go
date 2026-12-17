package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/k8s"
	"github.com/morandeirachema/pamv2/internal/restrict"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
)

// PAMv2's Phase 31 — a person's shell in a pod. A kubernetes target was
// brokered one operation at a time (POST /api/targets/{id}/kubectl), and a
// person who needed a shell took a token and ran `kubectl exec` outside PAMv2.
// With PAM_K8S_EXEC_SESSIONS the gateway opens pods/exec itself:
//
//	ssh -p 2222 <namespace>/<pod>[/<container>]@<cluster-target>@pam-host [command]
//
// The login runs every admission gate an SSH session runs (admit), the pod's
// namespace held to the admitting grants' namespaces; when the session starts,
// the target's one k8s_token_request credential is opened (admit leaves it
// sealed) and, as that minting service account, PAMv2 makes an empty Secret
// for the session and asks TokenRequest
// for a token of the template's service account bound to it, for the
// shortest life the API allows. The token is on record (k8s.token_issued, its
// jti beside the session's id) before it is used, is used once to open the
// stream, and is never shown; the minting token is not kept meanwhile. When
// the session ends the credential is opened again and the Secret deleted,
// and the API server refuses the token from then on (k8s.token_ended). The
// session is recorded, watched, listed and killed as a telnet session is: one
// exec per connection, so one token per session.

// k8sSecretPrefix names a session's binding Secret: the prefix and the
// session's id, so the cluster's own objects and audit log name the session
// PAMv2's trail does.
const k8sSecretPrefix = "pamv2-session-"

// The reasons a kubernetes target's session is not brokered, for the audit
// row (session.denied reason:…).
const (
	k8sRefusedOff       = "k8s-exec-off"
	k8sRefusedNoPod     = "no-pod"
	k8sRefusedNoMinting = "no-minting-credential"
)

// k8sRefusal says why a kubernetes target's session cannot be brokered, or ""
// when it can: exec sessions are on, the login names a pod, and the
// credential mints.
func (p *Proxy) k8sRefusal(c *store.Credential, podLogin bool) string {
	switch {
	case !p.k8sExec:
		return k8sRefusedOff
	case !podLogin:
		return k8sRefusedNoPod
	case c == nil || c.SecretType != store.SecretTypeK8sTokenRequest:
		return k8sRefusedNoMinting
	}
	return ""
}

// refuseK8s is refuse's kubernetes arm: the protocol-not-proxyable refusal,
// saying which of the three it is.
func (p *Proxy) refuseK8s(ctx context.Context, chans <-chan ssh.NewChannel, actor string, target *store.Target, why string) {
	p.log.Warn("session denied: kubernetes exec session", "actor", actor, "target", target.Name, "why", why)
	p.audit(ctx, actor, "session.denied", "target:"+target.Name+" protocol:kubernetes reason:protocol-not-proxyable why:"+why)
	msg := "PAMv2: this target's protocol is not available through the proxy"
	switch why {
	case k8sRefusedNoPod:
		msg = "PAMv2: a Kubernetes session names its pod: ssh <namespace>/<pod>[/<container>]@" + target.Name + "@<pam-host>"
	case k8sRefusedNoMinting:
		msg = "PAMv2: this target has no k8s_token_request credential to make a session's token with"
	}
	rejectAll(chans, ssh.Prohibited, msg)
}

// k8sClientConfig is how target's API server is reached with tok: its URL
// (the agent broker's targets carry one; the server's are host and port), its
// CA when the target carries one, else PAM_K8S_CA_FILE.
func (p *Proxy) k8sClientConfig(t *store.Target, tok string) k8s.Config {
	cfg := p.k8sCfg
	cfg.URL = t.URL
	if cfg.URL == "" {
		cfg.URL = "https://" + net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	}
	if t.CA != "" {
		cfg.CA = []byte(t.CA)
	}
	cfg.Token = k8s.StaticToken(tok)
	return cfg
}

// serveK8sExec brokers one exec session in a pod, after admit.
func (p *Proxy) serveK8sExec(ctx context.Context, sconn *ssh.ServerConn, chans <-chan ssh.NewChannel, target *store.Target, cred *store.Credential, pod k8s.PodRef, actor, remote string, observe, breakGlass bool, bounds sessionBounds, rights string, rs *restrict.Set) {
	info := session.Info{
		Actor: actor, Target: target.Name, Protocol: "kubernetes", Remote: remote, CredUser: cred.Username,
		Deadline: bounds.deadline, DeadlineReason: bounds.reason,
	}
	connGone := make(chan struct{})
	go func() { _ = sconn.Wait(); close(connGone) }()
	p.serveSessionChannels(ctx, sconn, chans, info, cred, nil, func(nc ssh.NewChannel, sid string) {
		p.handleK8sExecSession(ctx, connGone, nc, target, cred, pod, actor, observe, breakGlass, sid, rights, rs)
		// One exec per connection: one token per session.
		sconn.Close()
	})
}

// k8sStart is what a session channel asked for before it started.
type k8sStart struct {
	req        *ssh.Request
	command    []string
	typed      string // the shell, or the person's command as they typed it
	tty        bool
	cols, rows uint16
}

// awaitK8sStart reads a channel's requests until it asks for a shell or a
// command, answering the ones before; nil is a channel that ended first, or
// asked for something a session in a pod cannot be (a subsystem, X11, a
// forward), which is refused, or that the rights refuse.
func (p *Proxy) awaitK8sStart(ctx context.Context, reqs <-chan *ssh.Request, target *store.Target, cred *store.Credential, actor, rights string, observe bool) *k8sStart {
	st := &k8sStart{cols: 80, rows: 24}
	denied := func(right string) bool {
		if store.RightsAllow(rights, right) {
			return false
		}
		p.audit(ctx, actor, "session.right_denied", fmt.Sprintf("target:%s cred_user:%s right:%s", target.Name, cred.Username, right))
		return true
	}
	for {
		req, ok := <-reqs
		if !ok {
			return nil
		}
		switch req.Type {
		case "pty-req":
			var m ptyReq
			if ssh.Unmarshal(req.Payload, &m) == nil {
				if c, r := clampDim(m.Cols), clampDim(m.Rows); c != 0 && r != 0 {
					st.cols, st.rows = c, r
				}
			}
			st.tty = true
			reply(req, true)
		case "env":
			reply(req, true)
		case "shell":
			if denied(store.RightSSHShell) {
				reply(req, false)
				return nil
			}
			st.req, st.command, st.typed = req, k8s.DefaultShell, strings.Join(k8s.DefaultShell, " ")
			return st
		case "exec":
			var m struct{ Command string }
			if observe || ssh.Unmarshal(req.Payload, &m) != nil || strings.TrimSpace(m.Command) == "" {
				reply(req, false) // a read-only session runs nothing
				continue
			}
			if denied(store.RightSSHExec) {
				reply(req, false)
				return nil
			}
			st.req, st.command, st.typed = req, []string{"/bin/sh", "-c", m.Command}, m.Command
			return st
		default: // subsystem (sftp), x11-req, …: not something pods/exec carries
			reply(req, false)
		}
	}
}

// handleK8sExecSession runs one session channel: command control and the
// record, the supervision and recording gates, the token, the stream, and the
// token's end.
func (p *Proxy) handleK8sExecSession(ctx context.Context, connGone <-chan struct{}, nc ssh.NewChannel, target *store.Target, cred *store.Credential, pod k8s.PodRef, actor string, observe, breakGlass bool, sid, rights string, rs *restrict.Set) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	st := p.awaitK8sStart(ctx, reqs, target, cred, actor, rights, observe)
	if st == nil {
		return
	}

	// Command control, before anything reaches the cluster: the deny and
	// allow lists and the person's restriction rules (subprotocol kubernetes)
	// match the canonical `kubectl exec …` line, so a site that forbids
	// `kubectl exec` forbids it here as on every other path.
	canonical := k8s.ExecCommand(pod, st.tty, st.typed)
	if pat, blocked := cmdguard.Check(p.guard, p.allowGuard, canonical); blocked {
		p.audit(ctx, actor, "command.blocked", fmt.Sprintf("target:%s via:proxy pattern:%s cmd:%s", target.Name, pat, auditCmd(canonical)))
		fmt.Fprintln(ch.Stderr(), "PAMv2: command blocked by policy")
		reply(st.req, false)
		return
	}
	if rm, ok := rs.Check("kubernetes", canonical); ok {
		p.audit(ctx, actor, rm.AuditAction(), fmt.Sprintf("target:%s via:proxy rule:%d pattern:%s cmd:%s", target.Name, rm.RuleID, auditValue(rm.Pattern, 128), auditCmd(canonical)))
		if rm.Action != restrict.ActionNotify {
			fmt.Fprintln(ch.Stderr(), "PAMv2: session ended by a restriction rule")
			reply(st.req, false)
			p.killRegistered(sid)
			return
		}
	}
	// On the record before it runs, or it does not run (PAMv2's Phase 6).
	if err := p.auditErr(ctx, actor, "k8s.exec", fmt.Sprintf("target:%s pod:%s cred_user:%s tty:%t cmd:%s",
		target.Name, pod.String(), cred.Username, st.tty, auditCmd(canonical))); err != nil {
		fmt.Fprintln(ch.Stderr(), "PAMv2: audit log unavailable; command not run")
		reply(st.req, false)
		return
	}
	reply(st.req, true)

	winCh := make(chan [2]uint16, 4)
	go func() {
		for req := range reqs {
			if req.Type == "window-change" && len(req.Payload) >= 8 {
				select {
				case winCh <- [2]uint16{clampDim(binary.BigEndian.Uint32(req.Payload[0:])), clampDim(binary.BigEndian.Uint32(req.Payload[4:]))}:
				default:
				}
			}
			reply(req, req.Type == "window-change")
		}
		close(winCh)
	}()

	if !p.supervised(ctx, ch.Stderr(), sid, observe, breakGlass, actor, target, cred) {
		exitStatus(ch, 1)
		return
	}
	rec, _, err := p.openSessionRecording(ctx, actor, target, cred, "kubernetes")
	if err != nil && p.requireRec {
		fmt.Fprintln(p.teeLive(ch.Stderr(), sid), "PAMv2: session recording is unavailable; session refused")
		exitStatus(ch, 1)
		return
	}
	defer p.closeSessionRecording(ctx, actor, target, cred, "kubernetes", rec)
	p.printSessionNotice(ctx, ch.Stderr(), rec, actor, target, cred)
	if rec != nil {
		_, _ = io.WriteString(rec, "$ "+canonical+"\r\n")
	}
	p.live.Publish(sid, []byte("$ "+canonical+"\r\n"))

	// The cluster calls that make the token and open the stream run under a
	// context the session's end cancels: a kill (a supervisor's, the idle
	// clock's, the grant's deadline) or the person leaving while the Secret,
	// the TokenRequest or the dial are under way stops them, and the exec is
	// not opened after it (the review of Phase 31).
	kctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-connGone:
			cancel()
		case <-kctx.Done():
		}
	}()
	ended := func() bool {
		select {
		case <-connGone:
			return true
		default:
			return kctx.Err() != nil
		}
	}
	tok, end, err := p.mintSessionToken(ctx, kctx, target, cred, pod, actor)
	if err != nil {
		fmt.Fprintln(p.teeLive(ch.Stderr(), sid), "PAMv2: "+err.Error())
		exitStatus(ch, 1)
		return
	}
	defer end()

	ec, err := k8s.New(p.k8sClientConfig(target, tok))
	tok = "" // the stream has its own copy; nothing below needs it
	var stream *k8s.ExecStream
	if err == nil && ended() {
		// The session ended while its token was made: no exec is opened,
		// and the deferred end deletes the Secret.
		p.audit(ctx, actor, "session.error", fmt.Sprintf("target:%s pod:%s reason:ended-before-exec", target.Name, pod.String()))
		return
	}
	if err == nil {
		stream, err = ec.ExecPod(kctx, k8s.ExecOptions{Pod: pod, Command: st.command, TTY: st.tty})
	}
	if err != nil && ended() {
		p.audit(ctx, actor, "session.error", fmt.Sprintf("target:%s pod:%s reason:ended-before-exec", target.Name, pod.String()))
		return
	}
	if err != nil {
		p.log.Error("kubernetes exec failed", "actor", actor, "target", target.Name, "pod", pod.String(), "err", err)
		p.audit(ctx, actor, "session.error", fmt.Sprintf("target:%s pod:%s reason:exec-failed error:%s", target.Name, pod.String(), auditValue(err.Error(), 200)))
		fmt.Fprintln(p.teeLive(ch.Stderr(), sid), "PAMv2: the pod could not be reached: "+clipMessage(err.Error(), 200))
		exitStatus(ch, 1)
		return
	}
	defer stream.Close()
	if st.tty {
		_ = stream.Resize(st.cols, st.rows)
	}
	// A kill (registry, idle, lifetime), the person leaving or the server
	// stopping closes the SSH connection; that closes the stream, which ends
	// the exec in the container.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-connGone:
		case <-ctx.Done():
		case <-done:
			return
		}
		_ = stream.Close()
	}()
	go func() {
		for wc := range winCh {
			if st.tty {
				_ = stream.Resize(wc[0], wc[1])
			}
		}
	}()
	if observe {
		go func() { _, _ = io.Copy(io.Discard, ch) }()
	} else {
		go func() {
			_, _ = io.Copy(stream, activityReader{r: ch, touch: p.sessions.Activity(sid)})
			// The person's end of input: a command reading it can finish. A
			// terminal's input has no end of its own (Ctrl-D is a byte), and
			// what was typed before it must reach the shell before anything
			// hangs it up, so a terminal ends with the shell or the connection.
			if !st.tty {
				_ = stream.CloseStdin()
			}
		}()
	}

	cw := &capWriter{w: recWriter(ch, rec)}
	out := p.teeLive(cw, sid)
	var errOut io.Writer = ch.Stderr()
	if rec != nil {
		errOut = io.MultiWriter(ch.Stderr(), rec)
	}
	errOut = p.teeLive(errOut, sid)
	var errCopy sync.WaitGroup
	errCopy.Add(1)
	go func() {
		defer errCopy.Done()
		_, _ = io.Copy(errOut, stream.Stderr())
	}()
	_, cerr := io.Copy(out, stream.Stdout())
	_ = stream.Close()
	errCopy.Wait()
	if errors.Is(cerr, errRecordingLimit) || cw.capped {
		p.auditRecordLimit(ctx, actor, target, cred)
	}
	code, werr := stream.Wait()
	if werr != nil {
		p.log.Info("kubernetes exec ended without a status", "actor", actor, "target", target.Name, "pod", pod.String(), "err", werr)
		exitStatus(ch, 255)
		return
	}
	exitStatus(ch, uint32(code)) // #nosec G115 -- 0..255, read from the API server's status
}

// mintSessionToken makes the session's token: as the minting service account
// whose token cred vaults, opened here, an empty Secret for this session in
// the service account's namespace, then a token of the template's service
// account bound to it, for the shortest life the API allows. It is on record
// before it is returned, or it is not used. end deletes the Secret, which ends
// the token, and records that; it is called whatever happens after. The
// cluster calls run under kctx, which the session's end cancels; the record
// and the deletion under ctx, which outlives it.
func (p *Proxy) mintSessionToken(ctx, kctx context.Context, target *store.Target, cred *store.Credential, pod k8s.PodRef, actor string) (tok string, end func(), err error) {
	ns, sa, ok := strings.Cut(cred.Template, "/")
	if !ok || !k8s.ValidNamespace(ns) || !k8s.ValidServiceAccount(sa) {
		p.audit(ctx, actor, "session.error", fmt.Sprintf("target:%s cred_user:%s reason:bad-template", target.Name, cred.Username))
		return "", nil, errors.New("the target's k8s_token_request credential names no service account (template namespace/name)")
	}
	minter, err := jitDecrypt(ctx, p.vault, target, cred)
	if err != nil {
		p.log.Error("credential decryption failed", "actor", actor, "target", target.Name, "err", err)
		p.audit(ctx, actor, "credential.decrypt_failed", "target:"+target.Name+" cred_user:"+cred.Username+" op:connect")
		return "", nil, errors.New("credential unavailable")
	}
	mc, err := k8s.New(p.k8sClientConfig(target, minter))
	if err != nil {
		p.audit(ctx, actor, "session.error", fmt.Sprintf("target:%s reason:k8s-client error:%s", target.Name, auditValue(err.Error(), 200)))
		return "", nil, errors.New("the target's API server cannot be reached")
	}
	sid := session.IDFrom(ctx)
	if sid == "" {
		sid = session.NewID()
	}
	name := k8sSecretPrefix + sid
	uid, err := mc.CreateBindingSecret(kctx, ns, name, sid, map[string]string{
		"pamv2.io/actor": actor, "pamv2.io/target": target.Name, "pamv2.io/pod": pod.String(),
	})
	if err != nil {
		p.log.Error("kubernetes session token: the binding secret", "actor", actor, "target", target.Name, "err", err)
		p.audit(ctx, actor, "session.error", fmt.Sprintf("target:%s pod:%s reason:token-failed step:secret error:%s", target.Name, pod.String(), auditValue(err.Error(), 200)))
		return "", nil, errors.New("the session's token could not be made")
	}
	bound := "secret/" + ns + "/" + name
	var jti string
	end = func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.k8sEndTimeout())
		defer cancel()
		// The minting token is opened again to delete, not kept for the
		// session's life.
		outcome := "deleted"
		derr := errors.New("the credential could not be opened")
		if again, oerr := jitDecrypt(dctx, p.vault, target, cred); oerr == nil {
			if dc, cerr := k8s.New(p.k8sClientConfig(target, again)); cerr == nil {
				derr = dc.DeleteSecret(dctx, ns, name, uid)
			} else {
				derr = cerr
			}
		}
		if derr != nil {
			// The token then lives to its expiry, ten minutes at most.
			outcome = "delete-failed"
			p.log.Error("kubernetes session token: the binding secret was not deleted; the token lives to its expiry", "target", target.Name, "secret", bound, "err", derr)
		}
		detail := fmt.Sprintf("target:%s service_account:%s/%s bound:%s outcome:%s", target.Name, ns, sa, bound, outcome)
		if jti != "" {
			detail += " jti:" + auditField(jti, 128)
		}
		p.auditClosing(ctx, actor, "k8s.token_ended", detail)
	}
	m, err := mc.RequestBoundToken(kctx, ns, sa, k8s.MinTokenSeconds, k8s.BoundObject{Kind: "Secret", Name: name, UID: uid})
	if err != nil {
		p.log.Error("kubernetes session token: TokenRequest", "actor", actor, "target", target.Name, "err", err)
		p.audit(ctx, actor, "session.error", fmt.Sprintf("target:%s pod:%s reason:token-failed step:token-request error:%s", target.Name, pod.String(), auditValue(err.Error(), 200)))
		end()
		return "", nil, errors.New("the session's token could not be made")
	}
	jti = m.ID
	detail := fmt.Sprintf("target:%s pod:%s service_account:%s/%s minted_by:%s expires_at:%s bound:%s",
		target.Name, pod.String(), ns, sa, cred.Username, m.ExpiresAt.UTC().Format(time.RFC3339), bound)
	if m.ID != "" {
		detail += " jti:" + auditField(m.ID, 128)
	}
	if err := p.auditErr(ctx, actor, "k8s.token_issued", detail); err != nil {
		end()
		return "", nil, errors.New("audit log unavailable; the session's token was not used")
	}
	return m.Token, end, nil
}

// k8sEndTimeout bounds the deletion that ends a session's token.
func (p *Proxy) k8sEndTimeout() time.Duration {
	if p.k8sCfg.Timeout > 0 {
		return p.k8sCfg.Timeout
	}
	return k8s.DefaultTimeout
}

// clipMessage bounds an error for the person's terminal.
func clipMessage(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
