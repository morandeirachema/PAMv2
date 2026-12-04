// Package mssqltest is an in-process SQL Server for tests (Phase 42): TDS 7.4
// over TCP with TLS negotiated in the prelogin (or, Strict, TDS 8.0 with TLS
// before the first byte), a LOGIN7 that accepts one SQL login and password, and
// SQL batches answered from a script table, SET SHOWPLAN_XML included, with a
// record of every login and batch. It speaks enough of the protocol for the
// driver db_query uses; it proves the order of what PAMvMCP sends and with
// which login, not SQL Server's semantics (the live suite, PAM_TEST_MSSQL_URL,
// does that).
//
// Since Phase 60 it also keeps logins: the administrative login's batch that
// creates a per-call login (CREATE LOGIN, CREATE USER, ALTER ROLE … ADD
// MEMBER, as mssqlexec.Ephemeral writes it) makes that login one it accepts,
// in that role, until the batch that drops it; a drop can be told to fail.
package mssqltest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

// Column is one result column: Type is int (a bigint), nvarchar, decimal (18
// digits, Scale of them after the point), uniqueidentifier or varbinary.
type Column struct {
	Name  string
	Type  string
	Scale int
}

// Error is a server error a script answers with.
type Error struct {
	Number  int32
	Message string
}

// Script is what one statement does. Plan lists the statement types its
// showplan names, top level ("SELECT", "UPDATE"; "StmtCond:UPDATE" is an IF
// around an UPDATE); nil derives one from the statement's first word (a
// SELECT with no FROM is "SELECT WITHOUT QUERY", as the real server says). A
// statement with Columns answers a result set, otherwise RowCount rows
// affected; Err answers an error instead, at run time (PlanErr at plan time);
// Hang answers nothing until the client sends an attention.
type Script struct {
	Plan     []string
	Columns  []Column
	Rows     [][]any
	RowCount int64
	Err      *Error
	PlanErr  *Error
	Hang     bool
}

// Login is what a client's LOGIN7 carried.
type Login struct {
	User           string
	Database       string
	App            string
	ReadOnlyIntent bool
	// TDS80 is true for a TDS 8.0 (strict) login.
	TDS80 bool
	// PasswordOK reports whether the password was the one accepted.
	PasswordOK bool
}

// Conn is the record of one connection.
type Conn struct {
	// TLS is the negotiated TLS version; zero if no TLS session was made.
	TLS    uint16
	Strict bool
	// LoggedIn is true once a LOGIN7 arrived (inside TLS, or not at all).
	LoggedIn bool
	Login    Login
	// RunAs is the user an EXECUTE AS USER switched the session to.
	RunAs      string
	Batches    []string
	Attentions int
}

// Server is the stub. Its address is 127.0.0.1; its certificate, for
// 127.0.0.1 and localhost, chains to CA().
type Server struct {
	t        testing.TB
	ln       net.Listener
	user     string
	password string
	caPEM    []byte
	cert     tls.Certificate

	mu        sync.Mutex
	scripts   map[string]Script
	users     map[string]bool
	conns     []*Conn
	strict    bool
	noEncrypt bool
	// Phase 60: logins the administrative login created (name → password),
	// the role each joined, what was created and dropped, and how many drops
	// are still to fail.
	logins      map[string]string
	roles       map[string]string
	created     []string
	dropped     []string
	failDrops   int
	failCreates int
}

// FailCreates makes the next n create batches fail half way: the login is
// made and the batch then errs, as one whose CREATE USER is refused does.
func (s *Server) FailCreates(n int) { s.mu.Lock(); s.failCreates = n; s.mu.Unlock() }

// LoginRole is a login the server holds and the role it joined.
type LoginRole struct{ Login, Role string }

// Logins returns the per-call logins that exist now, by name.
func (s *Server) Logins() []LoginRole {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]LoginRole, 0, len(s.logins))
	for l := range s.logins {
		out = append(out, LoginRole{Login: l, Role: s.roles[l]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Login < out[j].Login })
	return out
}

// Created and Dropped return the per-call logins created and dropped, in order.
func (s *Server) Created() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.created...)
}

func (s *Server) Dropped() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.dropped...)
}

// FailDrops makes the next n drop batches fail, as a login still connected does.
func (s *Server) FailDrops(n int) { s.mu.Lock(); s.failDrops = n; s.mu.Unlock() }

// expected is the password a user logs in with, "" for a user the server
// does not know.
func (s *Server) expected(user string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if user == s.user {
		return s.password
	}
	return s.logins[user]
}

var (
	createLoginRE = regexp.MustCompile(`^CREATE LOGIN \[(pam_[0-9a-f]+)\] WITH PASSWORD = N'([0-9a-f]+)', CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF; CREATE USER \[(pam_[0-9a-f]+)\] FOR LOGIN \[(pam_[0-9a-f]+)\]; ALTER ROLE \[([^\]]+)\] ADD MEMBER \[(pam_[0-9a-f]+)\];$`)
	dropLoginRE   = regexp.MustCompile(`^IF DATABASE_PRINCIPAL_ID\(N'(pam_[0-9a-f]+)'\) IS NOT NULL DROP USER \[(pam_[0-9a-f]+)\]; IF SUSER_ID\(N'(pam_[0-9a-f]+)'\) IS NOT NULL DROP LOGIN \[(pam_[0-9a-f]+)\];$`)
)

// logins answers the batches that create and drop a per-call login; false
// when the batch is neither.
func (s *Server) loginBatch(rec *Conn, m *msg, t string) bool {
	create, drop := createLoginRE.FindStringSubmatch(t), dropLoginRE.FindStringSubmatch(t)
	if create == nil && drop == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.Login.User != s.user {
		m.errorToken(15247, 16, "User does not have permission to perform this action.")
		m.done(2, 0)
		return true
	}
	if create != nil {
		login := create[1]
		if create[3] != login || create[4] != login || create[6] != login {
			m.errorToken(15151, 16, "mssqltest: the batch names more than one login")
			m.done(2, 0)
			return true
		}
		if _, ok := s.logins[login]; ok {
			m.errorToken(15025, 16, fmt.Sprintf("The server principal '%s' already exists.", login))
			m.done(2, 0)
			return true
		}
		if s.logins == nil {
			s.logins, s.roles = map[string]string{}, map[string]string{}
		}
		s.logins[login], s.roles[login] = create[2], create[5]
		s.created = append(s.created, login)
		if s.failCreates > 0 {
			s.failCreates--
			m.errorToken(15247, 16, "User does not have permission to perform this action.")
			m.done(2, 0)
			return true
		}
		m.done(0, 0)
		return true
	}
	login := drop[1]
	if drop[2] != login || drop[3] != login || drop[4] != login {
		m.errorToken(15151, 16, "mssqltest: the batch names more than one login")
		m.done(2, 0)
		return true
	}
	if s.failDrops > 0 {
		s.failDrops--
		m.errorToken(15434, 16, fmt.Sprintf("Could not drop login '%s' as the user is currently logged in.", login))
		m.done(2, 0)
		return true
	}
	if _, ok := s.logins[login]; ok {
		delete(s.logins, login)
		delete(s.roles, login)
		s.dropped = append(s.dropped, login)
	}
	m.done(0, 0)
	return true
}

// New starts a server accepting user/password, closed when the test ends.
func New(t testing.TB, user, password string) *Server {
	t.Helper()
	caPEM, cert := certificates(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{t: t, ln: ln, user: user, password: password, caPEM: caPEM, cert: cert,
		scripts: map[string]Script{}, users: map[string]bool{}}
	go s.accept()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

// Host and Port are where the server listens.
func (s *Server) Host() string { return "127.0.0.1" }
func (s *Server) Port() int    { return s.ln.Addr().(*net.TCPAddr).Port }

// CA is the PEM certificate the server's certificate chains to.
func (s *Server) CA() []byte { return s.caPEM }

// SetScript registers what a statement (its text, trimmed) does.
func (s *Server) SetScript(sql string, sc Script) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scripts[strings.TrimSpace(sql)] = sc
}

// AddUser declares a database user EXECUTE AS USER may name.
func (s *Server) AddUser(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[name] = true
}

// SetStrict makes new connections TDS 8.0: TLS first, ALPN tds/8.0.
func (s *Server) SetStrict(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.strict = v
}

// RefuseEncryption makes the prelogin answer that encryption is not
// supported.
func (s *Server) RefuseEncryption(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noEncrypt = v
}

// Conns returns a copy of every connection's record so far.
func (s *Server) Conns() []Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Conn, len(s.conns))
	for i, c := range s.conns {
		out[i] = *c
		out[i].Batches = append([]string(nil), c.Batches...)
	}
	return out
}

func (s *Server) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.serve(c)
	}
}

// update applies f to a connection's record under the lock.
func (s *Server) update(rec *Conn, f func(*Conn)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(rec)
}

const (
	pktBatch     = 1
	pktReply     = 4
	pktAttention = 6
	pktLogin7    = 16
	pktPrelogin  = 18

	maxPacket  = 4096 // the driver's default packet size
	maxMessage = 1 << 20
	ver74      = 0x74000004
	ver80      = 0x08000000
)

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	rec := &Conn{}
	s.mu.Lock()
	s.conns = append(s.conns, rec)
	strict, noEncrypt := s.strict, s.noEncrypt
	s.mu.Unlock()

	var rw io.ReadWriter = c
	if strict {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{s.cert}, NextProtos: []string{"tds/8.0"}, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			return
		}
		s.update(rec, func(r *Conn) { r.Strict, r.TLS = true, tc.ConnectionState().Version })
		rw = tc
	}
	if typ, _, err := readMessage(rw); err != nil || typ != pktPrelogin {
		return
	}
	enc := byte(1) // ENCRYPT_ON
	if noEncrypt {
		enc = 2 // ENCRYPT_NOT_SUP
	}
	if err := writeMessage(rw, pktReply, prelogin(enc)); err != nil {
		return
	}
	if !strict {
		if noEncrypt {
			// A client that requires encryption hangs up here; one that
			// does not would send its login in the clear, and is recorded.
			if typ, p, err := readMessage(rw); err == nil && typ == pktLogin7 {
				l, _ := parseLogin(p, s.expected)
				s.update(rec, func(r *Conn) { r.LoggedIn, r.Login = true, l })
			}
			return
		}
		// TLS inside TDS prelogin packets, TLS 1.2 as SQL Server's TDS 7.x
		// speaks it; after the handshake the TLS records travel bare.
		hc := &handshakeConn{Conn: c}
		tc := tls.Server(hc, &tls.Config{Certificates: []tls.Certificate{s.cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, SessionTicketsDisabled: true}) // #nosec G402 -- test server: TLS 1.2 is what TDS 7.x prelogin speaks
		if err := tc.Handshake(); err != nil {
			return
		}
		if err := hc.flush(); err != nil {
			return
		}
		hc.raw = true
		s.update(rec, func(r *Conn) { r.TLS = tc.ConnectionState().Version })
		rw = tc
	}

	typ, p, err := readMessage(rw)
	if err != nil || typ != pktLogin7 {
		return
	}
	login, err := parseLogin(p, s.expected)
	if err != nil {
		return
	}
	s.update(rec, func(r *Conn) { r.LoggedIn, r.Login = true, login })
	if !login.PasswordOK {
		var m msg
		m.errorToken(18456, 14, fmt.Sprintf("Login failed for user '%s'.", login.User))
		m.done(2, 0)
		_ = writeMessage(rw, pktReply, m.b)
		return
	}
	var m msg
	m.loginAck()
	m.done(0, 0)
	if err := writeMessage(rw, pktReply, m.b); err != nil {
		return
	}

	showplan := false
	for {
		typ, p, err := readMessage(rw)
		if err != nil {
			return
		}
		var m msg
		switch typ {
		case pktAttention:
			s.update(rec, func(r *Conn) { r.Attentions++ })
			m.done(0x20, 0) // DONE_ATTN
		case pktBatch:
			text, err := batchText(p)
			if err != nil {
				return
			}
			s.update(rec, func(r *Conn) { r.Batches = append(r.Batches, text) })
			if !s.batch(rec, &m, text, &showplan) {
				continue // a hang: answer only the attention
			}
		default:
			m.errorToken(50000, 16, fmt.Sprintf("mssqltest: request type %d is not served", typ))
			m.done(2, 0)
		}
		if err := writeMessage(rw, pktReply, m.b); err != nil {
			return
		}
	}
}

var executeAsRE = regexp.MustCompile(`EXECUTE AS USER = N'([^']*)' WITH NO REVERT;`)

// batch answers one SQL batch into m; false means answer nothing.
func (s *Server) batch(rec *Conn, m *msg, text string, showplan *bool) bool {
	t := strings.TrimSpace(text)
	up := strings.ToUpper(t)
	if s.loginBatch(rec, m, t) {
		return true
	}
	switch {
	case up == "SET SHOWPLAN_XML ON":
		*showplan = true
		m.done(0, 0)
		return true
	case up == "SET SHOWPLAN_XML OFF":
		*showplan = false
		m.done(0, 0)
		return true
	case strings.HasPrefix(up, "SET XACT_ABORT ON;"):
		if sub := executeAsRE.FindStringSubmatch(t); sub != nil {
			s.mu.Lock()
			known := s.users[sub[1]]
			s.mu.Unlock()
			if !known {
				m.errorToken(15517, 16, "Cannot execute as the database principal because the principal \""+sub[1]+"\" does not exist, this type of principal cannot be impersonated, or you do not have permission.")
				m.done(2, 0)
				return true
			}
			s.update(rec, func(r *Conn) { r.RunAs = sub[1] })
		}
		m.done(0, 0)
		return true
	case up == "BEGIN TRANSACTION", up == "COMMIT TRANSACTION", up == "IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION":
		m.done(0, 0)
		return true
	}
	s.mu.Lock()
	sc, ok := s.scripts[t]
	s.mu.Unlock()
	if !ok {
		m.errorToken(208, 16, "Invalid object name in: "+t)
		m.done(2, 0)
		return true
	}
	if *showplan {
		if sc.PlanErr != nil {
			m.errorToken(sc.PlanErr.Number, 16, sc.PlanErr.Message)
			m.done(2, 0)
			return true
		}
		m.colMetadata([]Column{{Name: "Microsoft SQL Server 2005 XML Showplan", Type: "nvarchar(max)"}})
		m.row([]Column{{Type: "nvarchar(max)"}}, []any{planXML(t, sc.Plan)})
		m.done(0x10, 1)
		return true
	}
	switch {
	case sc.Hang:
		return false
	case sc.Err != nil:
		m.errorToken(sc.Err.Number, 16, sc.Err.Message)
		m.done(2, 0)
	case sc.Columns != nil:
		m.colMetadata(sc.Columns)
		for _, r := range sc.Rows {
			m.row(sc.Columns, r)
		}
		m.done(0x10, uint64(len(sc.Rows)))
	default:
		m.done(0x10, uint64(sc.RowCount)) // #nosec G115 -- a test's row count
	}
	return true
}

// planXML is a showplan document naming the given top-level statements.
func planXML(text string, plan []string) string {
	if plan == nil {
		word := strings.ToUpper(strings.Fields(text + " x")[0])
		switch word {
		case "WITH":
			word = "SELECT"
		case "SELECT":
			// As SQL Server 2022 names a SELECT that reads no table.
			if !strings.Contains(" "+strings.ToUpper(strings.Join(strings.Fields(text), " "))+" ", " FROM ") {
				word = "SELECT WITHOUT QUERY"
			}
		case "EXEC", "EXECUTE":
			word = "EXECUTE PROC"
		}
		plan = []string{word}
	}
	var b strings.Builder
	b.WriteString(`<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan" Version="1.564" Build="16.0.1000.6"><BatchSequence><Batch><Statements>`)
	for i, p := range plan {
		el, typ := "StmtSimple", p
		if k, v, ok := strings.Cut(p, ":"); ok {
			el, typ = k, v
		}
		esc := func(s string) string {
			return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
		}
		if el == "StmtSimple" {
			fmt.Fprintf(&b, `<StmtSimple StatementText="%s" StatementId="%d" StatementCompId="%d" StatementType="%s"><QueryPlan CachedPlanSize="16"><RelOp NodeId="0" PhysicalOp="Constant Scan" LogicalOp="Constant Scan"/></QueryPlan></StmtSimple>`, esc(text), i+1, i+1, esc(typ))
		} else {
			fmt.Fprintf(&b, `<%s StatementType="COND"><Condition/><Then><Statements><StmtSimple StatementType="%s"/></Statements></Then></%s>`, el, esc(typ), el)
		}
	}
	b.WriteString(`</Statements></Batch></BatchSequence></ShowPlanXML>`)
	return b.String()
}

// --- the wire ---

// readMessage reads packets up to the one marked end-of-message.
func readMessage(r io.Reader) (byte, []byte, error) {
	var out []byte
	var typ byte
	for {
		var h [8]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return 0, nil, err
		}
		size := int(binary.BigEndian.Uint16(h[2:4]))
		if size < 8 || size > 32767 {
			return 0, nil, errors.New("mssqltest: bad packet size")
		}
		body := make([]byte, size-8)
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, nil, err
		}
		typ = h[0]
		out = append(out, body...)
		if len(out) > maxMessage {
			return 0, nil, errors.New("mssqltest: message too large")
		}
		if h[1]&1 != 0 {
			return typ, out, nil
		}
	}
}

// writeMessage writes payload as packets of the driver's size.
func writeMessage(w io.Writer, typ byte, payload []byte) error {
	id := byte(1)
	for first := true; first || len(payload) > 0; first = false {
		n := min(len(payload), maxPacket-8)
		status := byte(0)
		if n == len(payload) {
			status = 1
		}
		pkt := make([]byte, 8, 8+n)
		pkt[0], pkt[1], pkt[6] = typ, status, id
		binary.BigEndian.PutUint16(pkt[2:4], uint16(8+n)) // #nosec G115 -- at most maxPacket
		pkt = append(pkt, payload[:n]...)
		if _, err := w.Write(pkt); err != nil {
			return err
		}
		payload = payload[n:]
		id++
	}
	return nil
}

// handshakeConn carries the TLS handshake inside TDS prelogin packets, as
// the driver's own does on the other side: what TLS writes is held until it
// next reads, then sent as one message.
type handshakeConn struct {
	net.Conn
	raw  bool
	rbuf []byte
	wbuf []byte
}

func (h *handshakeConn) Read(b []byte) (int, error) {
	if h.raw {
		return h.Conn.Read(b)
	}
	if err := h.flush(); err != nil {
		return 0, err
	}
	if len(h.rbuf) == 0 {
		typ, p, err := readMessage(h.Conn)
		if err != nil {
			return 0, err
		}
		if typ != pktPrelogin {
			return 0, errors.New("mssqltest: expected the TLS handshake in a prelogin packet")
		}
		h.rbuf = p
	}
	n := copy(b, h.rbuf)
	h.rbuf = h.rbuf[n:]
	return n, nil
}

func (h *handshakeConn) Write(b []byte) (int, error) {
	if h.raw {
		return h.Conn.Write(b)
	}
	h.wbuf = append(h.wbuf, b...)
	return len(b), nil
}

func (h *handshakeConn) flush() error {
	if len(h.wbuf) == 0 {
		return nil
	}
	err := writeMessage(h.Conn, pktPrelogin, h.wbuf)
	h.wbuf = nil
	return err
}

// prelogin is the server's prelogin answer: VERSION and ENCRYPTION.
func prelogin(enc byte) []byte {
	version := []byte{16, 0, 0x03, 0xE8, 0, 0} // 16.0.1000.0
	opts := [][2]any{{byte(0), version}, {byte(1), []byte{enc}}}
	off := uint16(len(opts)*5 + 1)
	var head, data []byte
	for _, o := range opts {
		v := o[1].([]byte)
		head = append(head, o[0].(byte), byte(off>>8), byte(off), byte(len(v)>>8), byte(len(v)))
		data = append(data, v...)
		off += uint16(len(v)) // #nosec G115 -- a few bytes
	}
	return append(append(head, 0xFF), data...)
}

// parseLogin reads a LOGIN7 record (MS-TDS 2.2.6.4).
// parseLogin reads a LOGIN7; expected is the password its user logs in with,
// "" for a user the server does not know.
func parseLogin(p []byte, expected func(user string) string) (Login, error) {
	if len(p) < 94 {
		return Login{}, errors.New("mssqltest: short login")
	}
	field := func(at int) ([]byte, bool) {
		off, n := int(binary.LittleEndian.Uint16(p[at:])), 2*int(binary.LittleEndian.Uint16(p[at+2:]))
		if off+n > len(p) {
			return nil, false
		}
		return p[off : off+n], true
	}
	str := func(at int) string {
		b, ok := field(at)
		if !ok {
			return ""
		}
		return ucs2(b)
	}
	pw, _ := field(44)
	clear := make([]byte, len(pw))
	for i, b := range pw {
		b ^= 0xA5
		clear[i] = b<<4 | b>>4
	}
	user := str(40)
	want := expected(user)
	return Login{
		User:           user,
		App:            str(48),
		Database:       str(68),
		ReadOnlyIntent: p[26]&0x20 != 0,
		TDS80:          binary.LittleEndian.Uint32(p[4:]) == ver80,
		PasswordOK:     want != "" && ucs2(clear) == want,
	}, nil
}

// batchText is a SQL batch's text, after its ALL_HEADERS.
func batchText(p []byte) (string, error) {
	if len(p) < 4 {
		return "", errors.New("mssqltest: short batch")
	}
	n := int(binary.LittleEndian.Uint32(p))
	if n < 4 || n > len(p) || (len(p)-n)%2 != 0 {
		return "", errors.New("mssqltest: bad batch headers")
	}
	return ucs2(p[n:]), nil
}

func ucs2(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func toUCS2(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

// msg builds a token stream.
type msg struct{ b []byte }

func (m *msg) u8(v byte)    { m.b = append(m.b, v) }
func (m *msg) u16(v uint16) { m.b = binary.LittleEndian.AppendUint16(m.b, v) }
func (m *msg) u32(v uint32) { m.b = binary.LittleEndian.AppendUint32(m.b, v) }
func (m *msg) u64(v uint64) { m.b = binary.LittleEndian.AppendUint64(m.b, v) }
func (m *msg) bvarchar(s string) {
	u := toUCS2(s)
	m.u8(byte(len(u) / 2)) // #nosec G115 -- short names
	m.b = append(m.b, u...)
}

func (m *msg) done(status uint16, count uint64) {
	m.u8(0xFD)
	m.u16(status)
	m.u16(0xC1)
	m.u64(count)
}

func (m *msg) loginAck() {
	m.u8(0xAD)
	m.u16(10)
	m.u8(1)
	m.b = binary.BigEndian.AppendUint32(m.b, ver74)
	m.u8(0)
	m.u32(0)
}

func (m *msg) errorToken(number int32, class byte, text string) {
	var e msg
	e.u32(uint32(number)) // #nosec G115 -- an error number
	e.u8(1)
	e.u8(class)
	u := toUCS2(text)
	e.u16(uint16(len(u) / 2)) // #nosec G115 -- a short message
	e.b = append(e.b, u...)
	e.bvarchar("MSSQLTEST")
	e.bvarchar("")
	e.u32(1)
	m.u8(0xAA)
	m.u16(uint16(len(e.b))) // #nosec G115 -- a short message
	m.b = append(m.b, e.b...)
}

var collation = []byte{0x09, 0x04, 0xD0, 0x00, 0x34} // Latin1_General_CI_AS

func (m *msg) colMetadata(cols []Column) {
	m.u8(0x81)
	m.u16(uint16(len(cols))) // #nosec G115 -- a test's columns
	for _, c := range cols {
		m.u32(0)      // user type
		m.u16(0x0001) // nullable
		switch c.Type {
		case "int":
			m.u8(0x26)
			m.u8(8)
		case "nvarchar":
			m.u8(0xE7)
			m.u16(8000)
			m.b = append(m.b, collation...)
		case "nvarchar(max)":
			m.u8(0xE7)
			m.u16(0xFFFF)
			m.b = append(m.b, collation...)
		case "decimal":
			m.u8(0x6A)
			m.u8(9)
			m.u8(18)
			m.u8(byte(c.Scale)) // #nosec G115 -- 0..18
		case "uniqueidentifier":
			m.u8(0x24)
			m.u8(16)
		case "varbinary":
			m.u8(0xA5)
			m.u16(8000)
		default:
			panic("mssqltest: unknown column type " + c.Type)
		}
		m.bvarchar(c.Name)
	}
}

func (m *msg) row(cols []Column, vals []any) {
	m.u8(0xD1)
	for i, c := range cols {
		v := vals[i]
		switch c.Type {
		case "int":
			if v == nil {
				m.u8(0)
				continue
			}
			m.u8(8)
			m.u64(uint64(toInt(v))) // #nosec G115 -- two's complement on the wire
		case "nvarchar":
			if v == nil {
				m.u16(0xFFFF)
				continue
			}
			u := toUCS2(v.(string))
			m.u16(uint16(len(u))) // #nosec G115 -- under 8000 in tests
			m.b = append(m.b, u...)
		case "nvarchar(max)":
			if v == nil {
				m.u64(^uint64(0))
				continue
			}
			u := toUCS2(v.(string))
			m.u64(uint64(len(u)))
			for len(u) > 0 { // PLP chunks
				n := min(len(u), 1000)
				m.u32(uint32(n)) // #nosec G115 -- at most 1000
				m.b = append(m.b, u[:n]...)
				u = u[n:]
			}
			m.u32(0)
		case "decimal":
			if v == nil {
				m.u8(0)
				continue
			}
			s := v.(string)
			sign := byte(1)
			if strings.HasPrefix(s, "-") {
				sign, s = 0, s[1:]
			}
			mag, err := strconv.ParseUint(strings.Replace(s, ".", "", 1), 10, 64)
			if err != nil {
				panic(err)
			}
			m.u8(9)
			m.u8(sign)
			m.u64(mag)
		case "uniqueidentifier":
			if v == nil {
				m.u8(0)
				continue
			}
			raw, err := hex.DecodeString(strings.ReplaceAll(v.(string), "-", ""))
			if err != nil || len(raw) != 16 {
				panic("mssqltest: bad uniqueidentifier")
			}
			// SQL Server's order: the first three groups little-endian.
			wire := []byte{raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6]}
			m.u8(16)
			m.b = append(m.b, append(wire, raw[8:]...)...)
		case "varbinary":
			if v == nil {
				m.u16(0xFFFF)
				continue
			}
			b := v.([]byte)
			m.u16(uint16(len(b))) // #nosec G115 -- under 8000 in tests
			m.b = append(m.b, b...)
		}
	}
}

func toInt(v any) int64 {
	switch x := v.(type) {
	case int:
		return int64(x)
	case int64:
		return x
	}
	panic(fmt.Sprintf("mssqltest: %T is not an int", v))
}

// certificates makes a CA and a server certificate for 127.0.0.1 and
// localhost, signed by it.
func certificates(t testing.TB) ([]byte, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mssqltest CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}
}
