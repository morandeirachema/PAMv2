package proxy

// mysqlproxy.go is the MySQL gateway (PAMv2's Phase 29), the sibling of the
// PostgreSQL and SQL Server ones: a person signs in to PAMv2 as
// <credential-user>@<target> with their PAM key as the password, the
// admission is the one every session takes (gates.go), and PAMv2 signs in to
// the real server with the vaulted password, which the person never holds.
// Every statement is on record before it runs, prepared statements with
// their text, and goes through the command rules and step-up; the session is
// watched, recorded and ended as the others are.
//
// The operator's leg is TLS or nothing: the PAM key reaches the gateway as
// caching_sha2_password's full authentication, which a client sends only
// over TLS. The target's leg is TLS too, verified when PAM_DB_UPSTREAM_CA or
// _TLS_VERIFY says so. A client's request to sign in again as somebody else
// (COM_CHANGE_USER), replication and cloning are refused; LOCAL INFILE is
// never offered.
//
// A target that asks for it (PAMv2's Phase 34) holds no standing account for
// people: a db_zsp credential names the template, a role, and the target's
// provisioner makes 'pam_<session>'@'<host>' with it for the session alone
// (internal/mysqlacct), which is dropped when the session ends, whatever
// happened. Nobody signs in as the provisioner, nor as an agent's
// administrative login, at this door.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/alert"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/logging"
	"github.com/morandeirachema/pamv2/internal/mysqlacct"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/ratelimit"
	"github.com/morandeirachema/pamv2/internal/recording"
	"github.com/morandeirachema/pamv2/internal/restrict"
	"github.com/morandeirachema/pamv2/internal/session"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// MySQL error numbers the gateway answers with.
const (
	mysqlErrAccessDenied uint16 = 1045 // ER_ACCESS_DENIED_ERROR, 28000
	mysqlErrPolicy       uint16 = 1227 // ER_SPECIFIC_ACCESS_DENIED_ERROR, 42000
)

// MySQLConfig is the gateway's configuration: the same value as the other
// database gateways' (a conversion of DBConfig), so a setting cannot reach
// one listener and not the other.
type MySQLConfig MSSQLConfig

// MySQLProxy brokers MySQL sessions with just-in-time credential injection.
type MySQLProxy struct {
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
	chain        *recordChain
	authLimiter  *ratelimit.Limiter
	upstreamTLS  *tls.Config
	maxRecBytes  int64
	gate         *gates
	pol          sqlPolicy
	onBreakGlass func(ctx context.Context, actor, detail string)
	// maker makes, records and drops a session's own account (PAMv2's Phase
	// 34).
	maker *mysqlacct.Maker
}

// NewMySQL constructs the gateway.
func NewMySQL(st store.Store, v *vault.Vault, resolver *auth.Resolver, cfg MySQLConfig) (*MySQLProxy, error) {
	if resolver == nil {
		return nil, errors.New("mysqlproxy: resolver is required")
	}
	if cfg.RecordingDir == "" {
		cfg.RecordingDir = "recordings"
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	m := &MySQLProxy{
		listener: listener{
			log:          logging.Component("mysqlproxy"),
			store:        st,
			component:    "mysqlproxy",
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
		chain:        newRecordChain(cfg.RecordingDir).keeping(cfg.Keeper),
		authLimiter:  ratelimit.New(cfg.AuthRatePerMin),
		upstreamTLS:  cfg.UpstreamTLS,
		maxRecBytes:  cfg.MaxRecordingBytes,
		onBreakGlass: cfg.OnBreakGlass,
	}
	stepupTTL := cfg.StepUpTTL
	if stepupTTL <= 0 {
		stepupTTL = 2 * time.Minute
	}
	m.gate = &gates{
		store:         st,
		vault:         v,
		log:           m.log,
		allowedProto:  protocolSet(cfg.AllowedProtocols),
		requireApprv:  cfg.RequireApproval,
		ungated:       ungatedDefault(cfg.RequireTargetGrant),
		ticketCheck:   cfg.TicketCheck,
		sessions:      cfg.Sessions,
		posture:       cfg.PostureAttestor,
		oncall:        cfg.OnCallAttestor,
		sessionMFA:    cfg.SessionMFA,
		requireReason: cfg.RequireReason,
		sourceAllow:   cfg.SourceAllowlist,
		alerter:       cfg.Alerter,
	}
	m.pol = sqlPolicy{
		guard:       cfg.CommandGuard,
		allowGuard:  cfg.CommandAllowGuard,
		stepupGuard: cfg.StepUpGuard,
		stepup:      cfg.StepUp,
		stepupTTL:   stepupTTL,
		live:        cfg.Live,
		prompt:      "mysql> ",
		via:         "mysql",
		viaInQuery:  true,
	}
	m.maker = &mysqlacct.Maker{
		Record: st,
		Audit: func(ctx context.Context, actor, action, detail string) error {
			return appendAuditErr(ctx, st, m.log, actor, action, detail)
		},
		Alert: func(ctx context.Context, actor, action, detail string) {
			if cfg.Alerter != nil {
				cfg.Alerter.Notify(ctx, alert.Event{Type: action, Actor: actor, Detail: detail, Time: time.Now().UTC()})
			}
		},
		Log:     m.log,
		Timeout: cfg.DialTimeout,
	}
	if m.clientTLS == nil {
		m.log.Warn("MySQL gateway has no certificate (set PAM_TLS_CERT/KEY): it takes TLS only, so every sign-in is refused")
	}
	if m.upstreamTLS == nil {
		m.log.Warn("upstream MySQL TLS is NOT verified (set PAM_DB_UPSTREAM_CA or PAM_DB_UPSTREAM_TLS_VERIFY to pin it)")
	}
	return m, nil
}

// ListenAndServe binds addr and serves until ctx is cancelled.
func (m *MySQLProxy) ListenAndServe(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return m.Serve(ctx, ln)
}

// Serve accepts connections until ctx is cancelled.
func (m *MySQLProxy) Serve(ctx context.Context, ln net.Listener) error {
	m.log.Info("database proxy listening", "addr", ln.Addr().String(), "protocol", "mysql")
	return m.serve(ctx, ln, m.handleConn, "mysql proxy accept error; retrying", "mysql-connection")
}

// nonce is 20 printable bytes, as a MySQL server's.
func nonce() []byte {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = b[i]%94 + 33
	}
	return b
}

func (m *MySQLProxy) handleConn(ctx context.Context, nConn net.Conn) {
	defer recoverPanicLog(m.log, "mysql-session")
	remote := nConn.RemoteAddr().String()
	_ = nConn.SetDeadline(time.Now().Add(handshakeTimeout))
	c := mysqlwire.NewConn(nConn)
	c.Limit = maxHandshakeMessage
	var conn net.Conn = nConn
	defer func() { conn.Close() }()
	fail := func(code uint16, state, msg string) { _ = c.WritePacket(mysqlwire.Err(code, state, msg)) }

	caps := mysqlwire.GatewayCaps
	if m.clientTLS != nil {
		caps |= mysqlwire.ClientSSL
	}
	n := nonce()
	var cid [4]byte
	_, _ = rand.Read(cid[:])
	hs := &mysqlwire.Handshake{ServerVersion: "8.4.0-PAMv2", ConnectionID: binary.LittleEndian.Uint32(cid[:]) &^ (1 << 31), Nonce: n, Capabilities: caps, Charset: 255, Status: 2, Plugin: mysqlwire.CachingSHA2}
	if err := c.WritePacket(hs.Encode()); err != nil {
		return
	}
	if !m.authLimiter.Allow(remoteHost(nConn.RemoteAddr())) {
		m.log.Warn("mysql authentication rate limited", "remote", remote)
		fail(mysqlErrAccessDenied, "28000", "PAMv2: too many sign-in attempts")
		return
	}
	p, err := c.ReadPacket()
	if err != nil {
		return
	}
	rsp, err := mysqlwire.ParseResponse(p)
	if err != nil {
		return
	}
	if !rsp.SSLRequest || m.clientTLS == nil {
		// The PAM key would have to cross in the clear: refuse before it does.
		fail(mysqlErrAccessDenied, "28000", "PAMv2: the MySQL gateway takes TLS only (ssl-mode=REQUIRED)")
		return
	}
	tconn := tls.Server(c.Stream(), m.clientTLS)
	if err := tconn.Handshake(); err != nil {
		return
	}
	conn = tconn
	seq := c.Seq
	c = mysqlwire.NewConn(tconn)
	c.Limit = maxHandshakeMessage
	c.Seq = seq
	if p, err = c.ReadPacket(); err != nil {
		return
	}
	if rsp, err = mysqlwire.ParseResponse(p); err != nil || rsp.SSLRequest {
		return
	}
	// The PAM key: caching_sha2_password's full authentication, which the
	// client sends as it is, over this TLS. A client that began with another
	// plugin is switched to it first.
	if rsp.Plugin != mysqlwire.CachingSHA2 {
		if err := c.WritePacket(mysqlwire.AuthSwitch(mysqlwire.CachingSHA2, n)); err != nil {
			return
		}
		if _, err := c.ReadPacket(); err != nil {
			return
		}
	}
	if err := c.WritePacket(mysqlwire.FullAuth()); err != nil {
		return
	}
	pw, err := c.ReadPacket()
	if err != nil {
		return
	}
	key := strings.TrimRight(string(pw), "\x00")
	loginName := rsp.User
	principal, err := m.resolver.Resolve(ctx, key)
	if err != nil {
		m.log.Warn("mysql authentication failed", "login", auditField(loginName, 64), "remote", remote)
		m.audit(ctx, auditField(loginName, 64), "proxy.auth_failed", "proto:mysql remote:"+remote)
		fail(mysqlErrAccessDenied, "28000", "PAMv2: authentication failed")
		return
	}
	actor := principal.Name
	_ = nConn.SetDeadline(time.Time{})
	noteBreakGlass(ctx, m.store, m.log, m.onBreakGlass, principal, "mysql login:"+auditField(loginName, 64))

	database := rsp.Database
	credUser, targetName := splitLogin(loginName)
	ctx = session.WithID(ctx, session.NewID())
	res := m.gate.admit(ctx, admitRequest{
		principal:      principal,
		targetName:     targetName,
		credUser:       credUser,
		remoteAddr:     remote,
		expectProtocol: "mysql",
		// A session's own account (PAMv2's Phase 34) is made at dial time:
		// its credential stores no secret.
		skipDecrypt: func(c *store.Credential) bool { return c.IsZSP() },
		refuseCred: func(c *store.Credential) string {
			if c.MakesAccounts() {
				return "an administrative login that makes accounts opens no session"
			}
			return ""
		},
		startAudit: func(t *store.Target, cr *store.Credential) (string, string) {
			return "db.session.start", fmt.Sprintf("target:%s db:%s cred_user:%s via:mysql", t.Name, auditValueDB(database), cr.Username)
		},
	})
	if res.outcome != admitOK {
		sqlRefuse(ctx, &m.listener, res, actor, loginName, "mysql", "MySQL",
			func(reason string) {
				m.log.Warn("db session denied", "actor", actor, "login", auditField(loginName, 64), "reason", reason, "protocol", "mysql")
				sqlDeny(ctx, &m.listener, &m.pol, actor, loginName, reason, func(msg string) { fail(mysqlErrAccessDenied, "28000", msg) })
			},
			func(_ sqlFailKind, msg string) { fail(mysqlErrAccessDenied, "28000", msg) })
		return
	}
	target, cred, secret := res.target, res.cred, res.secret
	// The database the client named at sign-in is a USE the target runs
	// before anything else: the rules see it as they see COM_INIT_DB.
	if database != "" {
		use := "USE `" + database + "`"
		if pat, blocked := cmdguard.Check(m.pol.guard, m.pol.allowGuard, use); blocked {
			m.audit(ctx, actor, "command.blocked", fmt.Sprintf("target:%s via:mysql pattern:%s sql:%s", target.Name, pat, auditCmd(use)))
			fail(mysqlErrPolicy, "42000", "PAMv2: command blocked by policy")
			return
		}
	}

	// Zero standing privilege (PAMv2's Phase 34): a db_zsp credential has the
	// provisioner make the session's own account, which the session signs in
	// as and which is dropped when it ends. The drop is deferred before the
	// upstream connection's close, so it runs after it: a server keeps an
	// account dropped under an open session until that session ends.
	dialUser := cred.Username
	var made *mysqlacct.Made
	if cred.SecretType == store.SecretTypeDBZSP {
		var merr error
		if made, merr = m.makeAccount(ctx, actor, target, cred); merr != nil {
			m.log.Error("the session's account could not be made", "actor", actor, "target", target.Name, "err", merr)
			m.audit(ctx, actor, "db.session.error", fmt.Sprintf("target:%s db:%s via:mysql error:%s", target.Name, auditValueDB(database), auditField(merr.Error(), 200)))
			fail(mysqlErrAccessDenied, "28000", "PAMv2: the session's account could not be made")
			return
		}
		defer m.maker.Drop(context.WithoutCancel(ctx), made)
		dialUser, secret = made.Name, made.Password
	}

	up, err := m.dialUpstream(ctx, target, dialUser, secret, rsp, made)
	secret = ""
	if err != nil {
		m.log.Error("upstream database connection failed", "actor", actor, "target", target.Name, "err", err)
		m.audit(ctx, actor, "db.session.error", fmt.Sprintf("target:%s db:%s via:mysql error:%s", target.Name, auditValueDB(database), auditField(err.Error(), 200)))
		fail(mysqlErrAccessDenied, "28000", "PAMv2: upstream connection failed")
		return
	}
	defer up.Net().Close()
	if err := c.WritePacket(mysqlwire.OK()); err != nil {
		return
	}
	m.log.Info("db session started", "actor", actor, "target", target.Name, "db", database, "cred_user", cred.Username, "remote", remote, "protocol", "mysql")

	var rec *Recording
	if r, rerr := newRecording(context.Background(), m.recordingDir,
		recording.Title(m.opaqueNames, time.Now(), "mysql-"+target.Name, actor), time.Now(), m.maxRecBytes, m.recKey); rerr == nil {
		rec = r
	} else {
		m.audit(ctx, actor, "session.record_failed", "proto:mysql target:"+target.Name+" err:"+rerr.Error())
		if m.requireRec {
			fail(mysqlErrAccessDenied, "28000", "PAMv2: session recording unavailable")
			return
		}
	}
	var sid string
	if m.sessions != nil {
		sid = m.sessions.Register(session.Info{
			ID:    session.IDFrom(ctx),
			Actor: actor, Target: target.Name, Protocol: "mysql", Remote: remote, Started: time.Now(),
			Deadline: res.bounds.deadline, DeadlineReason: res.bounds.reason,
		}, func() { conn.Close(); up.Net().Close() })
		defer m.sessions.Remove(sid)
		m.pol.live.Publish(sid, watermarkBanner(actor, target.Name))
	}
	defer func() {
		if rec != nil {
			path, sum, n := rec.Close()
			chainHash := m.chain.append(path, sum)
			m.auditClosing(ctx, actor, "session.record",
				fmt.Sprintf("proto:mysql target:%s file:%s sha256:%s bytes:%d chain:%s", target.Name, filepath.Base(path), sum, n, chainHash))
		}
		m.log.Info("db session ended", "actor", actor, "target", target.Name, "protocol", "mysql")
		m.auditClosing(ctx, actor, "db.session.end", "target:"+target.Name+" via:mysql")
		m.fireSessionEnd(cred.ID)
	}()
	c.Limit = 0
	m.relay(ctx, c, up, conn, actor, target, rec, sid, res.restrictions, made != nil)
}

// dialUpstream signs in to the target as the vaulted account, over TLS, with
// the client's capabilities, database, character set and attributes. The
// capabilities that frame a server's answers must be the same on both legs,
// since the answers are passed on unchanged.
//
// A session's own account (made, PAMv2's Phase 34) signs in with no
// database, since its privileges are its template's, a role it holds only
// once it is set; the session is readied (the role set, its grants read and
// refused if they administer the server, the client's database opened)
// before the client is told it is in.
func (m *MySQLProxy) dialUpstream(ctx context.Context, target *store.Target, user, secret string, client *mysqlwire.Response, made *mysqlacct.Made) (*mysqlwire.Client, error) {
	cfg := mysqlwire.DialConfig{
		Addr: net.JoinHostPort(target.Host, strconv.Itoa(target.Port)), User: user, Password: secret,
		Database: client.Database, TLS: m.upstreamTLS, Caps: client.Capabilities &^ mysqlwire.ClientSSL,
		Charset: client.Charset, Attrs: client.Attrs, Timeout: m.dialTimeout,
	}
	if made != nil {
		cfg.Database, cfg.Caps = "", cfg.Caps&^mysqlwire.ClientConnectWithDB
	}
	up, err := mysqlwire.Dial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if want, got := client.Capabilities&mysqlwire.Format, up.Caps&mysqlwire.Format; want != got {
		up.Net().Close()
		return nil, fmt.Errorf("the target does not frame its answers as the client asked (capabilities %#x, the target agreed %#x)", want, got)
	}
	if made != nil {
		_ = up.Net().SetDeadline(time.Now().Add(m.dialTimeout))
		if err := m.maker.Ready(ctx, made, up, client.Database); err != nil {
			up.Net().Close()
			return nil, err
		}
		_ = up.Net().SetDeadline(time.Time{})
	}
	return up, nil
}

// makeAccount has the target's provisioner make the session's own account
// with the db_zsp credential's template (PAMv2's Phase 34). The provisioner's
// password is opened here and again for the drop, never held in between.
func (m *MySQLProxy) makeAccount(ctx context.Context, actor string, target *store.Target, cred *store.Credential) (*mysqlacct.Made, error) {
	prov, err := findProvisioner(ctx, m.store, target.ID)
	if err != nil {
		return nil, err
	}
	if prov.SecretType != store.SecretTypePassword {
		return nil, errors.New("the target's provisioner is not a password credential")
	}
	sid := session.IDFrom(ctx)
	return m.maker.Make(ctx, mysqlacct.Request{
		Addr: net.JoinHostPort(target.Host, strconv.Itoa(target.Port)), TLS: m.upstreamTLS, TLSMode: tlsMode(m.upstreamTLS),
		TargetID: target.ID, Target: target.Name, CredentialID: prov.ID, User: prov.Username,
		Secret:   func(ctx context.Context) (string, error) { return jitDecrypt(ctx, m.vault, target, prov) },
		Template: cred.Template, ID: sid, Holder: "session:" + sid, Actor: actor, Via: "mysql",
	})
}

// passedCommands are the commands a brokered session may send, beside the
// statements the relay reads (COM_QUERY, COM_STMT_PREPARE, COM_INIT_DB) and
// COM_STMT_EXECUTE, which it records: none of these does anything a
// statement did not already pass. Every other command is refused, by name
// where it has one (refusedCommands): an allow list, because a command byte
// nobody listed is one nobody read (the review of 2026-12-16 found
// COM_REFRESH, which flushes privileges and deletes binary logs, passed on
// unread).
var passedCommands = map[byte]bool{
	mysqlwire.ComPing: true, mysqlwire.ComStatistics: true, mysqlwire.ComStmtSendLongData: true,
	mysqlwire.ComStmtClose: true, mysqlwire.ComStmtReset: true, mysqlwire.ComSetOption: true,
	mysqlwire.ComStmtFetch: true, mysqlwire.ComResetConnection: true,
}

// refusedCommands names the commands no brokered session may send: signing
// in again as somebody else, replication, cloning, killing other sessions by
// id, and the server's own administration.
var refusedCommands = map[byte]string{
	mysqlwire.ComChangeUser:     "com_change_user",
	mysqlwire.ComBinlogDump:     "com_binlog_dump",
	mysqlwire.ComBinlogDumpGTID: "com_binlog_dump_gtid",
	mysqlwire.ComRegisterSlave:  "com_register_replica",
	mysqlwire.ComClone:          "com_clone",
	mysqlwire.ComProcessKill:    "com_process_kill",
	mysqlwire.ComDebug:          "com_debug",
	0x07:                        "com_refresh",
	0x08:                        "com_shutdown",
}

// killStatement is SQL's KILL [CONNECTION|QUERY] <id>: a session's id names
// the target's threads, not this person's, and the mysql client sends one on
// Ctrl-C over a connection of its own. Refused, as COM_PROCESS_KILL is.
var killStatement = regexp.MustCompile(`(?is)^\s*(/\*.*?\*/\s*)*KILL\b`)

// mysqlSQLClient answers a refused statement with an ERR, which leaves the
// session usable: a command and its answer are one exchange.
type mysqlSQLClient struct{ send func([]byte) error }

func (c mysqlSQLClient) refuse(msg string) {
	_ = c.send(mysqlwire.Frame(1, mysqlwire.Err(mysqlErrPolicy, "42000", msg)))
}

func (c mysqlSQLClient) refuseFatal(msg string) { c.refuse(msg) }

// relay brokers commands until either side closes. Each command from the
// client is read whole; a statement (COM_QUERY, COM_STMT_PREPARE,
// COM_INIT_DB) goes through the command rules, step-up and the record before
// it is passed on; the server's answers are passed back packet by packet.
func (m *MySQLProxy) relay(ctx context.Context, client *mysqlwire.Conn, up *mysqlwire.Client, clientConn net.Conn, actor string, target *store.Target, rec *Recording, sid string, rs *restrict.Set, ownAccount bool) {
	relayCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var once sync.Once
	stop := func() { cancel(); clientConn.Close(); up.Net().Close() }
	var cmu sync.Mutex
	send := func(raw []byte) error {
		cmu.Lock()
		defer cmu.Unlock()
		return client.WriteRaw(raw)
	}
	cl := mysqlSQLClient{send: send}
	// The text of each prepared statement, by the id the server gave it, so
	// an execution is on record with what it runs.
	var smu sync.Mutex
	stmts := map[uint32]string{}
	var pending []string // prepares sent, oldest first, not yet answered
	touch := m.sessions.Activity(sid)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // client -> upstream
		defer wg.Done()
		defer once.Do(stop)
		defer recoverPanicLog(m.log, "mysql-c2u")
		tell := func(msg string) { cl.refuse(msg) }
		for {
			p, err := client.ReadPacket()
			if err != nil || len(p) == 0 {
				return
			}
			touch()
			cmd := p[0]
			switch cmd {
			case mysqlwire.ComQuery, mysqlwire.ComStmtPrepare, mysqlwire.ComInitDB, mysqlwire.ComStmtExecute, mysqlwire.ComQuit:
			default:
				if !passedCommands[cmd] {
					name, known := refusedCommands[cmd]
					if !known {
						name = fmt.Sprintf("command_0x%02x", cmd)
					}
					m.audit(ctx, actor, "command.blocked", fmt.Sprintf("target:%s via:mysql pattern:%s sql:[%s]", target.Name, name, name))
					cl.refuse("PAMv2: " + name + " is not brokered")
					continue
				}
			}
			var text, record string
			switch cmd {
			case mysqlwire.ComQuery:
				text = string(p[1:])
				record = text
			case mysqlwire.ComStmtPrepare:
				text = string(p[1:])
				record = "PREPARE " + text
			case mysqlwire.ComInitDB:
				text = "USE `" + string(p[1:]) + "`"
				record = text
			case mysqlwire.ComStmtExecute:
				if len(p) >= 5 {
					id := binary.LittleEndian.Uint32(p[1:5])
					smu.Lock()
					st, ok := stmts[id]
					smu.Unlock()
					if !ok {
						st = "[unknown statement]"
					}
					record = "EXECUTE " + strconv.FormatUint(uint64(id), 10) + ": " + st
				}
			case mysqlwire.ComQuit:
				_ = up.WriteRaw(mysqlwire.Frame(0, p))
				return
			}
			if text != "" && killStatement.MatchString(text) {
				m.audit(ctx, actor, "command.blocked", fmt.Sprintf("target:%s via:mysql pattern:kill sql:%s", target.Name, auditCmd(text)))
				cl.refuse("PAMv2: KILL names the target's threads, not yours, and is not brokered")
				continue
			}
			if text != "" && ownAccount && m.accountChangeRefused(ctx, cl, actor, target, text) {
				continue
			}
			if text != "" {
				if blocked, kill := sqlBlockedStatement(ctx, &m.listener, &m.pol, cl, actor, target, text, false, rs); blocked {
					if kill {
						return
					}
					continue
				}
				if sqlStepUpRefused(relayCtx, &m.listener, &m.pol, cl, actor, target, text, sid, false) {
					continue
				}
			}
			if record != "" && sqlRecordQuery(ctx, &m.listener, &m.pol, rec, actor, target, record, sid, tell) {
				return
			}
			if cmd == mysqlwire.ComStmtPrepare {
				smu.Lock()
				pending = append(pending, text)
				smu.Unlock()
			}
			if err := up.WriteRaw(mysqlwire.Frame(0, p)); err != nil {
				return
			}
		}
	}()
	go func() { // upstream -> client
		defer wg.Done()
		defer once.Do(stop)
		defer recoverPanicLog(m.log, "mysql-u2c")
		for {
			raw, payload, err := up.ReadRaw()
			if err != nil {
				return
			}
			// The first packet of an answer to a prepare is a PREPARE_OK of
			// exactly twelve bytes, or an ERR: matched to the prepares in the
			// order they were sent.
			if raw[3] == 1 && len(payload) > 0 {
				smu.Lock()
				if len(pending) > 0 {
					switch {
					case payload[0] == 0x00 && len(payload) == 12:
						stmts[binary.LittleEndian.Uint32(payload[1:5])] = pending[0]
						pending = pending[1:]
					case payload[0] == 0xff:
						pending = pending[1:]
					}
				}
				smu.Unlock()
			}
			if err := send(raw); err != nil {
				return
			}
		}
	}()
	wg.Wait()
}

// tlsMode is how the gateway's upstream leg verifies, for the record of an
// account it makes (PAMv2's Phase 34): the sweep never verifies less.
func tlsMode(c *tls.Config) string {
	if c == nil {
		return store.TLSAny
	}
	return store.TLSUpstream
}

// accountChangeRefused refuses, on a session that runs as an account PAMv2
// made, a statement that would change the account, its password above all,
// which would outlive a drop that failed (the review of Phase 34).
func (m *MySQLProxy) accountChangeRefused(ctx context.Context, cl mysqlSQLClient, actor string, target *store.Target, text string) bool {
	if !mysqlacct.ChangesAccount(text) {
		return false
	}
	m.audit(ctx, actor, "command.blocked", fmt.Sprintf("target:%s via:mysql pattern:account_change sql:%s", target.Name, auditCmd(text)))
	cl.refuse("PAMv2: the session's account is PAMv2's: it is not changed")
	return true
}
