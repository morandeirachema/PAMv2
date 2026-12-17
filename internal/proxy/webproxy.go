package proxy

// webproxy.go is the web session listener (PAMv2's Phase 30): a person opens
// a self-hosted web admin console through PAMv2, which makes the console's
// login with the vaulted secret and proxies the session under its own
// origin. The browser holds one cookie, PAMv2's, naming the session; the
// console's cookies stay here, in the session's jar, so what the console
// would accept as a login never reaches the browser.
//
// The door is the in-portal terminal's: POST /api/web-token mints a token for
// ONE web target, sixty seconds, single use, which the browser brings to
// /_pam/open on this listener. The admission is the one every session takes
// (gates.go), and so are the recording, the live registry, supervision and
// the idle clock. Every request is on the record before it is passed on
// (the recording has each one, the trail each that changes something and each
// page that is opened), the command rules and the restriction rules read it
// as "METHOD /path?query", and a refused one never reaches the console.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/logging"
	"github.com/morandeirachema/pamv2/internal/ratelimit"
	"github.com/morandeirachema/pamv2/internal/recording"
	"github.com/morandeirachema/pamv2/internal/restrict"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/vault"
	"github.com/morandeirachema/pamv2/internal/webproxy"
)

// WebConfig is the web listener's configuration: the database gateways' (a
// conversion of DBConfig), whose UpstreamTLS here verifies the consoles.
type WebConfig MSSQLConfig

// webCookie is the one cookie the browser holds: the session's id.
const webCookie = "pam_web"

// maxWebBody bounds a request body the listener passes on.
const maxWebBody = 64 << 20

// WebProxy brokers web sessions.
type WebProxy struct {
	listener
	vault        *vault.Vault
	recKey       recording.KeyWrapper
	opaqueNames  bool
	resolver     *auth.Resolver
	recordingDir string
	sessions     *session.Registry
	requireRec   bool
	dialTimeout  time.Duration
	clientTLS    *tls.Config
	upstreamTLS  *tls.Config
	chain        *recordChain
	authLimiter  *ratelimit.Limiter
	maxRecBytes  int64
	gate         *gates
	guard        *cmdguard.Guard
	allowGuard   *cmdguard.Guard
	live         *session.Hub
	onBreakGlass func(ctx context.Context, actor, detail string)

	mu   sync.Mutex
	open map[string]*webSession
}

// webSession is one open web session.
type webSession struct {
	id       string // the cookie's value
	sid      string // the registry's id
	ctx      context.Context
	actor    string
	target   *store.Target
	credID   int64
	credUser string
	login    webproxy.Login
	secret   string // basic and header logins only: what every request carries
	upstream *url.URL
	client   *http.Client
	rec      *Recording
	rs       *restrict.Set
	deadline time.Time
	touch    func()

	mu    sync.Mutex
	ended bool
}

// NewWeb constructs the web listener. It serves https only: the session's
// cookie is the session.
func NewWeb(st store.Store, v *vault.Vault, resolver *auth.Resolver, cfg WebConfig) (*WebProxy, error) {
	if resolver == nil {
		return nil, errors.New("webproxy: resolver is required")
	}
	if cfg.ClientTLS == nil {
		return nil, errors.New("webproxy: the web session listener needs PAM_TLS_CERT and PAM_TLS_KEY: its cookie is the session")
	}
	if cfg.RecordingDir == "" {
		cfg.RecordingDir = "recordings"
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	w := &WebProxy{
		listener: listener{
			log:          logging.Component("webproxy"),
			store:        st,
			component:    "webproxy",
			onSessionEnd: cfg.OnSessionEnd,
			conns:        make(map[net.Conn]struct{}),
		},
		vault:        v,
		recKey:       recKeyFor(cfg.EncryptRecordings, v),
		opaqueNames:  cfg.OpaqueRecordingNames,
		resolver:     resolver,
		recordingDir: cfg.RecordingDir,
		sessions:     cfg.Sessions,
		requireRec:   cfg.RequireRecording,
		dialTimeout:  cfg.DialTimeout,
		clientTLS:    cfg.ClientTLS,
		upstreamTLS:  cfg.UpstreamTLS,
		chain:        newRecordChain(cfg.RecordingDir).keeping(cfg.Keeper),
		authLimiter:  ratelimit.New(cfg.AuthRatePerMin),
		maxRecBytes:  cfg.MaxRecordingBytes,
		guard:        cfg.CommandGuard,
		allowGuard:   cfg.CommandAllowGuard,
		live:         cfg.Live,
		onBreakGlass: cfg.OnBreakGlass,
		open:         map[string]*webSession{},
	}
	w.gate = &gates{
		store: st, vault: v, log: w.log, allowedProto: protocolSet(cfg.AllowedProtocols),
		requireApprv: cfg.RequireApproval, ungated: ungatedDefault(cfg.RequireTargetGrant),
		ticketCheck: cfg.TicketCheck, sessions: cfg.Sessions, posture: cfg.PostureAttestor,
		oncall: cfg.OnCallAttestor, sessionMFA: cfg.SessionMFA, requireReason: cfg.RequireReason,
		sourceAllow: cfg.SourceAllowlist, alerter: cfg.Alerter,
	}
	if w.upstreamTLS == nil {
		w.log.Warn("web consoles' certificates are NOT verified (set PAM_WEB_UPSTREAM_CA or PAM_WEB_UPSTREAM_TLS_VERIFY)")
	}
	return w, nil
}

// ListenAndServe binds addr and serves until ctx is cancelled.
func (w *WebProxy) ListenAndServe(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return w.Serve(ctx, ln)
}

// Serve serves https on ln until ctx is cancelled, then ends every session.
func (w *WebProxy) Serve(ctx context.Context, ln net.Listener) error {
	w.log.Info("web session listener", "addr", ln.Addr().String())
	srv := &http.Server{
		Handler:           http.HandlerFunc(w.serveHTTP),
		TLSConfig:         w.clientTLS,
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		w.mu.Lock()
		open := make([]*webSession, 0, len(w.open))
		for _, s := range w.open {
			open = append(open, s)
		}
		w.mu.Unlock()
		for _, s := range open {
			w.end(s, "listener-stopped")
		}
		close(done)
	}()
	err := srv.ServeTLS(ln, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		<-done
		return nil
	}
	return err
}

// page answers the browser with a short page of PAMv2's own.
func page(rw http.ResponseWriter, status int, msg string) {
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Security-Policy", "default-src 'none'")
	rw.WriteHeader(status)
	fmt.Fprintf(rw, "<!doctype html><title>PAMv2</title><pre>PAMv2: %s</pre>", html.EscapeString(msg))
}

func (w *WebProxy) serveHTTP(rw http.ResponseWriter, r *http.Request) {
	defer recoverPanicLog(w.log, "web-request")
	switch r.URL.Path {
	case "/_pam/open":
		w.openSession(rw, r)
		return
	case "/_pam/end":
		if s := w.sessionOf(r); s != nil {
			w.end(s, "ended-by-the-person")
		}
		http.SetCookie(rw, &http.Cookie{Name: webCookie, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		page(rw, http.StatusOK, "the web session has ended")
		return
	}
	s := w.sessionOf(r)
	if s == nil {
		page(rw, http.StatusUnauthorized, "no web session: open one from the PAMv2 portal")
		return
	}
	w.forward(rw, r, s)
}

func (w *WebProxy) sessionOf(r *http.Request) *webSession {
	ck, err := r.Cookie(webCookie)
	if err != nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.open[ck.Value]
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// openSession spends a web token: the admission, the vaulted login made, the
// session registered and recorded, and the browser given its cookie.
func (w *WebProxy) openSession(rw http.ResponseWriter, r *http.Request) {
	remote := r.RemoteAddr
	host, _, _ := net.SplitHostPort(remote)
	if !w.authLimiter.Allow(host) {
		page(rw, http.StatusTooManyRequests, "too many attempts")
		return
	}
	ctx := r.Context()
	token := r.URL.Query().Get("t")
	principal, err := w.resolver.Resolve(ctx, token)
	if err == nil && principal.WebOnly {
		// Spent on first use, whatever follows: the link is in a URL.
		_ = w.store.DeleteSession(context.WithoutCancel(ctx), auth.TokenHash(token))
	}
	if err != nil {
		w.audit(ctx, "-", "proxy.auth_failed", "proto:web remote:"+remote)
		page(rw, http.StatusUnauthorized, "this link has expired or was used: open the console again from the portal")
		return
	}
	actor := principal.Name
	if principal.NarrowScope() != auth.ScopeWeb {
		w.audit(ctx, actor, "authz.denied", "proto:web reason:not-a-web-token")
		page(rw, http.StatusForbidden, "this is not a web session's link")
		return
	}
	noteBreakGlass(ctx, w.store, w.log, w.onBreakGlass, principal, "web")
	tgt, err := w.store.GetTarget(ctx, principal.WebTarget)
	if err != nil {
		page(rw, http.StatusNotFound, "the target is gone")
		return
	}
	ctx = session.WithID(context.WithoutCancel(ctx), session.NewID())
	res := w.gate.admit(ctx, admitRequest{
		principal: principal, targetName: tgt.Name, credUser: r.URL.Query().Get("u"), remoteAddr: remote,
		expectProtocol: "web", serving: auth.ScopeWeb, reason: r.URL.Query().Get("r"),
		startAudit: func(t *store.Target, cr *store.Credential) (string, string) {
			return "web.session.start", fmt.Sprintf("target:%s cred_user:%s via:web", t.Name, cr.Username)
		},
	})
	if res.outcome != admitOK {
		reason := res.reason
		if reason == "" {
			reason = "refused"
		}
		w.audit(ctx, actor, "web.session.denied", fmt.Sprintf("target:%s gate:%d reason:%s", tgt.Name, res.gate, auditField(reason, 120)))
		page(rw, http.StatusForbidden, "the session was refused: "+reason)
		return
	}
	target, cred, secret := res.target, res.cred, res.secret
	login, err := webproxy.ParseLogin(target.WebLogin)
	if err != nil {
		w.audit(ctx, actor, "web.session.error", "target:"+target.Name+" reason:"+auditField(err.Error(), 120))
		page(rw, http.StatusBadGateway, "the target's login is not set")
		return
	}
	upstream := &url.URL{Scheme: "https", Host: net.JoinHostPort(target.Host, strconv.Itoa(target.Port))}
	jar, _ := cookiejar.New(nil)
	tcfg := w.upstreamTLS
	if tcfg == nil {
		tcfg = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // #nosec G402 -- documented fallback, warned at start; PAM_WEB_UPSTREAM_CA/_TLS_VERIFY verifies
	} else {
		tcfg = tcfg.Clone()
		if tcfg.ServerName == "" {
			tcfg.ServerName = target.Host
		}
	}
	transport := &http.Transport{
		TLSClientConfig: tcfg, DialContext: (&net.Dialer{Timeout: w.dialTimeout}).DialContext,
		TLSHandshakeTimeout: w.dialTimeout, ResponseHeaderTimeout: 60 * time.Second, MaxIdleConnsPerHost: 8,
		ForceAttemptHTTP2: true,
	}
	client := &http.Client{Jar: nil, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if login.Mode == "form" {
		lc := &http.Client{Jar: jar, Transport: transport, Timeout: 30 * time.Second}
		if err := webproxy.FormLogin(ctx, lc, upstream, login, cred.Username, secret); err != nil {
			secret = ""
			w.audit(ctx, actor, "web.session.error", "target:"+target.Name+" reason:"+auditField(err.Error(), 160))
			page(rw, http.StatusBadGateway, "the console did not take the login")
			return
		}
		secret = "" // the session is its cookies now
	}
	s := &webSession{
		id: randomHex(32), ctx: ctx, actor: actor, target: target, credID: cred.ID, credUser: cred.Username,
		login: login, secret: secret, upstream: upstream, rs: res.restrictions,
	}
	if res.bounds.deadline != nil {
		s.deadline = *res.bounds.deadline
	}
	s.client = client
	s.client.Jar = jar
	if rec, rerr := newRecording(context.Background(), w.recordingDir,
		recording.Title(w.opaqueNames, time.Now(), "web-"+target.Name, actor), time.Now(), w.maxRecBytes, w.recKey); rerr == nil {
		s.rec = rec
	} else {
		w.audit(ctx, actor, "session.record_failed", "proto:web target:"+target.Name+" err:"+rerr.Error())
		if w.requireRec {
			page(rw, http.StatusServiceUnavailable, "the session cannot be recorded")
			return
		}
	}
	if w.sessions != nil {
		s.sid = w.sessions.Register(session.Info{
			ID: session.IDFrom(ctx), Actor: actor, Target: target.Name, Protocol: "web", Remote: remote, Started: time.Now(),
			Deadline: res.bounds.deadline, DeadlineReason: res.bounds.reason,
		}, func() { w.end(s, "ended-by-a-supervisor") })
		s.touch = w.sessions.Activity(s.sid)
		w.live.Publish(s.sid, watermarkBanner(actor, target.Name))
	}
	w.mu.Lock()
	w.open[s.id] = s
	w.mu.Unlock()
	w.log.Info("web session started", "actor", actor, "target", target.Name, "cred_user", cred.Username, "remote", remote)
	ck := &http.Cookie{Name: webCookie, Value: s.id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if !s.deadline.IsZero() {
		ck.Expires = s.deadline
	}
	http.SetCookie(rw, ck)
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

// end closes a session once: the cookie stops naming anything, the
// recording is sealed and chained, and the end is on record.
func (w *WebProxy) end(s *webSession, why string) {
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended = true
	s.secret = ""
	s.mu.Unlock()
	w.mu.Lock()
	delete(w.open, s.id)
	w.mu.Unlock()
	if s.rec != nil {
		path, sum, n := s.rec.Close()
		chainHash := w.chain.append(path, sum)
		w.auditClosing(s.ctx, s.actor, "session.record",
			fmt.Sprintf("proto:web target:%s file:%s sha256:%s bytes:%d chain:%s", s.target.Name, filepath.Base(path), sum, n, chainHash))
	}
	if w.sessions != nil && s.sid != "" {
		w.sessions.Remove(s.sid)
	}
	s.client.CloseIdleConnections()
	w.auditClosing(s.ctx, s.actor, "web.session.end", "target:"+s.target.Name+" via:web reason:"+why)
	w.fireSessionEnd(s.credID)
}

// hopHeaders are a connection's, never passed on.
var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// forward passes one request on, once it is on record and the rules let it.
func (w *WebProxy) forward(rw http.ResponseWriter, r *http.Request, s *webSession) {
	s.mu.Lock()
	ended := s.ended
	secret := s.secret
	s.mu.Unlock()
	if ended {
		page(rw, http.StatusGone, "the web session has ended")
		return
	}
	if !s.deadline.IsZero() && time.Now().After(s.deadline) {
		w.end(s, "deadline")
		page(rw, http.StatusGone, "the web session has reached its end")
		return
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		// What a WebSocket carries is not read by these rules, and so it is
		// not passed on.
		w.audit(s.ctx, s.actor, "command.blocked", fmt.Sprintf("target:%s via:web pattern:websocket request:%s", s.target.Name, auditCmd(webproxy.RequestLine(r))))
		page(rw, http.StatusNotImplemented, "a WebSocket is not brokered")
		return
	}
	if s.touch != nil {
		s.touch()
	}
	line := webproxy.RequestLine(r)
	if pat, blocked := cmdguard.Check(w.guard, w.allowGuard, line); blocked {
		w.audit(s.ctx, s.actor, "command.blocked", fmt.Sprintf("target:%s via:web pattern:%s request:%s", s.target.Name, pat, auditCmd(line)))
		page(rw, http.StatusForbidden, "the request is blocked by policy")
		return
	}
	if rm, ok := s.rs.Check("web", line); ok {
		w.audit(s.ctx, s.actor, rm.AuditAction(), fmt.Sprintf("target:%s via:web rule:%d pattern:%s request:%s", s.target.Name, rm.RuleID, auditValue(rm.Pattern, 128), auditCmd(line)))
		if rm.Action != restrict.ActionNotify {
			page(rw, http.StatusForbidden, "the session was ended by a restriction rule")
			w.end(s, "restriction-rule")
			return
		}
	}
	// On record before it runs: each request that changes something, and
	// each page opened, in the trail; every request in the recording.
	if r.Method != http.MethodGet && r.Method != http.MethodHead || r.Header.Get("Sec-Fetch-Dest") == "document" {
		if err := w.auditErr(s.ctx, s.actor, "web.request", "target:"+s.target.Name+" via:web request:"+auditCmd(line)); err != nil {
			page(rw, http.StatusServiceUnavailable, "the request could not be recorded, and was not passed on")
			w.end(s, "audit-unavailable")
			return
		}
	}
	out := r.Clone(s.ctx)
	out.RequestURI = ""
	out.URL = s.upstream.ResolveReference(&url.URL{Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery})
	out.Host = s.upstream.Host
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	out.Header.Del("Cookie")        // the browser's is PAMv2's; the console's are in the jar
	out.Header.Del("Authorization") // the login is PAMv2's to make
	if o := out.Header.Get("Origin"); o != "" {
		out.Header.Set("Origin", s.upstream.Scheme+"://"+s.upstream.Host)
	}
	if ref := out.Header.Get("Referer"); ref != "" {
		if u, err := url.Parse(ref); err == nil {
			u.Scheme, u.Host = s.upstream.Scheme, s.upstream.Host
			out.Header.Set("Referer", u.String())
		}
	}
	for _, ck := range s.client.Jar.Cookies(out.URL) {
		out.AddCookie(ck)
	}
	s.login.Inject(out, s.credUser, secret)
	if out.Body != nil {
		out.Body = http.MaxBytesReader(rw, out.Body, maxWebBody)
	}
	jar := s.client.Jar
	plain := &http.Client{Transport: s.client.Transport, CheckRedirect: s.client.CheckRedirect}
	resp, err := plain.Do(out) // #nosec G704 -- the host is the target's, set by an administrator; the session's path only reaches it
	if err != nil {
		w.record(s, line+" -> error")
		page(rw, http.StatusBadGateway, "the console did not answer")
		return
	}
	defer resp.Body.Close()
	jar.SetCookies(out.URL, resp.Cookies())
	for _, h := range hopHeaders {
		resp.Header.Del(h)
	}
	webproxy.StripResponse(resp.Header, s.upstream)
	for k, vs := range resp.Header {
		for _, v := range vs {
			rw.Header().Add(k, v)
		}
	}
	rw.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(rw, resp.Body)
	w.record(s, fmt.Sprintf("%s -> %d %dB", line, resp.StatusCode, n))
}

// record writes one line to the session's recording and the live hub.
func (w *WebProxy) record(s *webSession, line string) {
	b := []byte("web> " + line + "\r\n")
	if s.rec != nil {
		if _, err := s.rec.Write(b); errors.Is(err, errRecordingLimit) {
			w.audit(s.ctx, s.actor, "session.record_limit", "target:"+s.target.Name+" via:web reason:recording-size-cap")
			go w.end(s, "recording-size-cap")
		}
	}
	if s.sid != "" {
		w.live.Publish(s.sid, b)
	}
}
