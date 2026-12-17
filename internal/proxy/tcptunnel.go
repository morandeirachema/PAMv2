package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/morandeirachema/pamv2/internal/recording"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
)

// A tcp target (PAMv2's Phase 21) is a host and a port that speaks a
// protocol PAMv2 does not: an appliance's own management port, a licence
// server, a PLC. A person reaches it through the SSH gateway with a forwarded
// port (`ssh -N -L 4444:<target>:4444 -p 2222 <name>@<target>@pam-host`),
// after the same sign-in and the same admission as a session: grant,
// approval, time window, reason, per-session MFA. Nothing is injected,
// because PAMv2 does not speak the protocol. The tunnel is a session: listed
// while it is open, killed by the same route, ended by its grant's expiry
// and by the idle timeout; recorded as its start, its end and its two byte
// counts, and, with PAM_TCP_CAPTURE, its bytes as a .pcap sealed and chained
// like a recording, which ends the session rather than drop past its ceiling.

// maxTunnelsPerConn bounds the forwarded connections one session holds open.
const maxTunnelsPerConn = 16

// serveTCP brokers an admitted tcp target's connection.
func (p *Proxy) serveTCP(ctx context.Context, sconn *ssh.ServerConn, chans <-chan ssh.NewChannel, target *store.Target, actor, remote string, observe bool, bounds sessionBounds) {
	switch {
	case observe:
		p.audit(ctx, actor, "session.error", fmt.Sprintf("target:%s protocol:tcp reason:observer", target.Name))
		rejectAll(chans, ssh.Prohibited, "PAMv2: a tcp target has no session to observe")
		return
	case p.requireSup:
		// No supervisor can watch a byte stream nobody can read.
		p.audit(ctx, actor, "session.error", fmt.Sprintf("target:%s protocol:tcp reason:supervision-required", target.Name))
		rejectAll(chans, ssh.Prohibited, "PAMv2: a tcp target cannot be supervised live, and supervision is required")
		return
	case p.requireRec && !p.tcpCapture:
		p.audit(ctx, actor, "session.record_failed", fmt.Sprintf("proto:tcp target:%s err:capture-off", target.Name))
		rejectAll(chans, ssh.Prohibited, "PAMv2: session recording is required and tcp capture is off")
		return
	}
	var capture *pcapCapture
	if p.tcpCapture {
		title := recording.Title(p.opaqueNames, time.Now(), "tcp-"+target.Name, actor)
		c, err := newPCAPCapture(context.Background(), p.recordingDir, title, p.recKey, p.tcpCapMax, target.Port)
		if err != nil {
			p.audit(ctx, actor, "session.record_failed", fmt.Sprintf("proto:tcp target:%s err:%s", target.Name, auditField(err.Error(), 200)))
			if p.requireRec {
				rejectAll(chans, ssh.Prohibited, "PAMv2: session recording unavailable")
				return
			}
		} else {
			capture = c
		}
	}
	var sid string
	if p.sessions != nil {
		sid = p.sessions.Register(session.Info{
			ID:    session.IDFrom(ctx),
			Actor: actor, Target: target.Name, Protocol: "tcp", Remote: remote, Started: time.Now(),
			Deadline: bounds.deadline, DeadlineReason: bounds.reason,
		}, func() { sconn.Close() })
		defer p.sessions.Remove(sid)
	}
	touch := p.sessions.Activity(sid)
	p.log.Info("tcp tunnel started", "actor", actor, "target", target.Name, "addr", net.JoinHostPort(target.Host, strconv.Itoa(target.Port)))
	var sent, received atomic.Int64
	started := time.Now()
	defer func() {
		if capture != nil {
			path, sum, n := capture.Close()
			chainHash := p.chain.append(path, sum)
			p.auditClosing(ctx, actor, "session.record",
				fmt.Sprintf("proto:tcp target:%s file:%s sha256:%s bytes:%d chain:%s", target.Name, filepath.Base(path), sum, n, chainHash))
		}
		p.log.Info("tcp tunnel ended", "actor", actor, "target", target.Name)
		p.auditClosing(ctx, actor, "session.end", fmt.Sprintf("target:%s protocol:tcp sent:%d received:%d duration:%s",
			target.Name, sent.Load(), received.Load(), time.Since(started).Round(time.Second)))
	}()

	var live atomic.Int32
	var wg sync.WaitGroup
	var conns atomic.Int32
	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			nc.Reject(ssh.Prohibited, "PAMv2: a tcp target opens no shell; forward its port (ssh -N -L)")
			continue
		}
		var d directTCPIPExtra
		if err := ssh.Unmarshal(nc.ExtraData(), &d); err != nil {
			nc.Reject(ssh.Prohibited, "PAMv2: malformed forwarding request")
			continue
		}
		dest := net.JoinHostPort(d.DestAddr, strconv.Itoa(int(d.DestPort)))
		if int(d.DestPort) != target.Port || !sameHostAsTarget(d.DestAddr, target) {
			p.audit(ctx, actor, "forward.refused", fmt.Sprintf("target:%s dest:%s reason:not-the-target", target.Name, auditField(dest, 255)))
			nc.Reject(ssh.Prohibited, "PAMv2: a tcp target forwards to its own host and port only")
			continue
		}
		if live.Load() >= maxTunnelsPerConn {
			nc.Reject(ssh.ResourceShortage, "PAMv2: too many concurrent channels")
			continue
		}
		live.Add(1)
		wg.Add(1)
		conn := int(conns.Add(1))
		go func(nc ssh.NewChannel) {
			defer wg.Done()
			defer live.Add(-1)
			defer recoverPanicLog(p.log, "tcp")
			p.tunnel(ctx, nc, target, actor, conn, capture, touch, &sent, &received, func() { sconn.Close() })
		}(nc)
	}
	wg.Wait()
}

// tunnel carries one forwarded connection to the target.
func (p *Proxy) tunnel(ctx context.Context, nc ssh.NewChannel, target *store.Target, actor string, conn int, capture *pcapCapture, touch func(), sent, received *atomic.Int64, end func()) {
	addr := net.JoinHostPort(target.Host, strconv.Itoa(target.Port))
	up, err := (&net.Dialer{Timeout: p.dialTimeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		p.audit(ctx, actor, "forward.refused", fmt.Sprintf("target:%s dest:%s reason:dial-failed", target.Name, auditField(addr, 255)))
		nc.Reject(ssh.ConnectionFailed, "PAMv2: could not reach the target")
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		up.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	if capture != nil {
		capture.Open(conn)
	}
	guard := &captureGuard{p: p, ctx: ctx, actor: actor, target: target, end: end}
	full := guard.stop
	var pipes sync.WaitGroup
	pipes.Add(2)
	go func() { // the person to the target
		defer pipes.Done()
		buf := make([]byte, 32<<10)
		for {
			n, rerr := ch.Read(buf)
			if n > 0 {
				touch()
				if capture != nil && full(capture.Packet(conn, true, buf[:n])) {
					break
				}
				if _, werr := up.Write(buf[:n]); werr != nil {
					break
				}
				sent.Add(int64(n))
			}
			if rerr != nil {
				break
			}
		}
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			up.Close()
		}
	}()
	go func() { // the target to the person
		defer pipes.Done()
		buf := make([]byte, 32<<10)
		for {
			n, rerr := up.Read(buf)
			if n > 0 {
				if capture != nil && full(capture.Packet(conn, false, buf[:n])) {
					break
				}
				if _, werr := ch.Write(buf[:n]); werr != nil {
					break
				}
				received.Add(int64(n))
			}
			if rerr != nil {
				if rerr != io.EOF {
					p.log.Debug("tcp tunnel read ended", "target", target.Name, "err", rerr)
				}
				break
			}
		}
		_ = ch.CloseWrite()
	}()
	pipes.Wait()
	ch.Close()
	up.Close()
}

// captureGuard decides what an error writing a tunnel's capture means for
// the bytes not yet carried. Past the capture's ceiling the session ends:
// what was not captured is not carried. Any other failure (a full disk, a
// sealer or key failure) is recorded once, and with PAM_REQUIRE_RECORDING set
// ends the session the same way, as the gateway's other recordings do;
// without it the tunnel goes on uncaptured, on record. It treated every error
// but the ceiling as none and carried the bytes regardless.
type captureGuard struct {
	p      *Proxy
	ctx    context.Context
	actor  string
	target *store.Target
	end    func()
	once   sync.Once
}

// stop reports whether the tunnel must stop carrying bytes after err.
func (g *captureGuard) stop(err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, errCaptureFull):
		g.once.Do(func() {
			g.p.audit(g.ctx, g.actor, "session.record_limit", fmt.Sprintf("proto:tcp target:%s max_bytes:%d", g.target.Name, g.p.tcpCapMax))
		})
		g.end()
		return true
	}
	g.once.Do(func() {
		g.p.audit(g.ctx, g.actor, "session.record_failed", fmt.Sprintf("proto:tcp target:%s required:%t err:%s", g.target.Name, g.p.requireRec, auditField(err.Error(), 200)))
		g.p.log.Error("tcp capture failed", "target", g.target.Name, "required", g.p.requireRec, "err", err)
	})
	if g.p.requireRec {
		g.end()
		return true
	}
	return false
}
