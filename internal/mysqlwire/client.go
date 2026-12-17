package mysqlwire

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/fips"
)

// ClientCaps is what PAMv2 asks of a server as a client of its own (the
// rotation, an agent's statement): protocol 4.1, plugins, transactions, the
// deprecated EOF. No multi-statements: the server itself then refuses a
// second statement in one query.
const ClientCaps = ClientLongPassword | ClientFoundRows | ClientLongFlag | ClientProtocol41 | ClientTransactions |
	ClientSecureConnection | ClientPluginAuth | ClientPluginAuthLenencClientData | ClientDeprecateEOF | ClientMultiResults

// DialConfig is how PAMv2 signs in to a MySQL server.
type DialConfig struct {
	Addr     string
	User     string
	Password string
	Database string
	// TLS is the client's TLS configuration; the session is always TLS, and a
	// server that does not offer it is refused: the password crosses this
	// leg. nil trusts any certificate (the operator's choice, warned of where
	// it is made).
	TLS *tls.Config
	// Caps are the capabilities to ask for; 0 is ClientCaps. Never's are
	// always removed.
	Caps    uint32
	Charset byte
	// Attrs are connection attributes to send, encoded.
	Attrs   []byte
	Timeout time.Duration
}

// Client is a signed-in connection.
type Client struct {
	*Conn
	// Caps are the capabilities both sides agreed.
	Caps uint32
	// Server is what the server's handshake said.
	Server *Handshake
	// Plugin is the password plugin the sign-in used.
	Plugin string
}

// Dial signs in: TLS first, then the server's plugin, switching when it asks.
// mysql_native_password is SHA-1, refused by name in the FIPS build.
func Dial(ctx context.Context, cfg DialConfig) (*Client, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	nc, err := d.DialContext(ctx, "tcp", cfg.Addr)
	if err != nil {
		return nil, err
	}
	_ = nc.SetDeadline(time.Now().Add(timeout))
	cl, err := Handshake41(nc, cfg)
	if err != nil {
		nc.Close()
		return nil, err
	}
	_ = cl.Net().SetDeadline(time.Time{})
	return cl, nil
}

// Handshake41 signs in over a connection already open.
func Handshake41(nc net.Conn, cfg DialConfig) (*Client, error) {
	c := NewConn(nc)
	p, err := c.ReadPacket()
	if err != nil {
		return nil, err
	}
	hs, err := ParseHandshake(p)
	if err != nil {
		return nil, err
	}
	if hs.Capabilities&ClientSSL == 0 {
		return nil, errors.New("mysqlwire: the server does not offer TLS, and the password would cross in the clear")
	}
	if hs.Capabilities&ClientProtocol41 == 0 {
		return nil, errors.New("mysqlwire: the server is older than protocol 4.1")
	}
	want := cfg.Caps
	if want == 0 {
		want = ClientCaps
	}
	if cfg.Database != "" {
		want |= ClientConnectWithDB
	}
	if len(cfg.Attrs) > 0 {
		want |= ClientConnectAttrs
	}
	caps := (want | ClientSSL | ClientProtocol41 | ClientSecureConnection | ClientPluginAuth) &^ Never
	caps &= hs.Capabilities | ClientSSL
	charset := cfg.Charset
	if charset == 0 {
		charset = 255 // utf8mb4_0900_ai_ci
	}
	rsp := &Response{Capabilities: caps, MaxPacket: MaxPayload, Charset: charset, SSLRequest: true}
	if err := c.WritePacket(rsp.Encode()); err != nil {
		return nil, err
	}
	tcfg := cfg.TLS
	if tcfg == nil {
		tcfg = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // #nosec G402 -- the caller's documented choice: nil trusts any certificate
	} else {
		tcfg = tcfg.Clone()
		if tcfg.ServerName == "" {
			host, _, _ := net.SplitHostPort(cfg.Addr)
			tcfg.ServerName = host
		}
	}
	tconn := tls.Client(c.Stream(), fips.TLS(tcfg))
	if err := tconn.Handshake(); err != nil {
		return nil, fmt.Errorf("mysqlwire: tls: %w", err)
	}
	seq := c.Seq
	c = NewConn(tconn)
	c.Seq = seq
	plugin := hs.Plugin
	if plugin == "" {
		plugin = CachingSHA2
	}
	auth, err := answer(plugin, cfg.Password, hs.Nonce)
	if err != nil {
		return nil, err
	}
	rsp = &Response{Capabilities: caps, MaxPacket: MaxPayload, Charset: charset, User: cfg.User, AuthData: auth,
		Database: cfg.Database, Plugin: plugin, Attrs: cfg.Attrs}
	if err := c.WritePacket(rsp.Encode()); err != nil {
		return nil, err
	}
	for {
		p, err := c.ReadPacket()
		if err != nil {
			return nil, err
		}
		if len(p) == 0 {
			// An empty packet is no answer, and must not be read as one (the
			// review of 2026-12-16: p[0] below panicked on it).
			return nil, errors.New("mysqlwire: an empty packet during sign-in")
		}
		switch {
		case IsOK(p):
			return &Client{Conn: c, Caps: caps, Server: hs, Plugin: plugin}, nil
		case IsErr(p):
			return nil, ParseErr(p)
		case p[0] == 0xfe: // AuthSwitchRequest
			np, nonce, err := ParseAuthSwitch(p)
			if err != nil {
				return nil, err
			}
			plugin = np
			auth, err := answer(plugin, cfg.Password, nonce)
			if err != nil {
				return nil, err
			}
			if err := c.WritePacket(auth); err != nil {
				return nil, err
			}
		case p[0] == moreData && plugin == CachingSHA2 && len(p) == 2 && p[1] == sha2FastAuthSuccess:
			// the OK follows
		case p[0] == moreData && plugin == CachingSHA2 && len(p) == 2 && p[1] == sha2FullAuth:
			// The password itself, which only TLS carries: this leg is TLS.
			if err := c.WritePacket(append([]byte(cfg.Password), 0)); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("mysqlwire: an answer the sign-in does not expect (0x%02x)", p[0])
		}
	}
}

// answer is a plugin's first answer to nonce.
func answer(plugin, password string, nonce []byte) ([]byte, error) {
	switch plugin {
	case CachingSHA2:
		return ScrambleSHA2(password, nonce), nil
	case NativeSHA1:
		if fips.Enforced() {
			return nil, fips.Refuse("mysql_native_password (SHA-1)")
		}
		return ScrambleNative(password, nonce), nil
	}
	return nil, fmt.Errorf("mysqlwire: the password plugin %q is not one PAMv2 speaks", plugin)
}

// Result is one statement's answer.
type Result struct {
	Columns  []string
	Rows     [][]*string // nil is NULL
	Affected uint64
	// Truncated reports rows left unread at the limit.
	Truncated bool
}

// Query runs one statement and reads its answer, keeping at most maxRows
// rows (0: all). A statement that answers more than one result is refused
// after the first has been read: PAMv2 asks for one.
func (cl *Client) Query(sql string, maxRows int) (*Result, error) {
	cl.Seq = 0
	if err := cl.WritePacket(append([]byte{ComQuery}, sql...)); err != nil {
		return nil, err
	}
	p, err := cl.ReadPacket()
	if err != nil {
		return nil, err
	}
	if IsErr(p) {
		return nil, ParseErr(p)
	}
	if IsOK(p) {
		r := NewReader(p[1:])
		n, _ := r.Lenenc()
		res := &Result{Affected: n}
		if OKStatus(p)&ServerMoreResultsExists != 0 {
			return res, cl.drain()
		}
		return res, nil
	}
	r := NewReader(p)
	ncol, _ := r.Lenenc()
	if r.Err() != nil || ncol == 0 || ncol > 4096 {
		return nil, errors.New("mysqlwire: a result set's column count does not read")
	}
	res := &Result{}
	for i := uint64(0); i < ncol; i++ {
		p, err := cl.ReadPacket()
		if err != nil {
			return nil, err
		}
		cr := NewReader(p)
		for j := 0; j < 4; j++ { // catalog, schema, table, org_table
			cr.LenencString()
		}
		name, _ := cr.LenencString()
		if cr.Err() != nil {
			return nil, cr.Err()
		}
		res.Columns = append(res.Columns, name)
	}
	if cl.Caps&ClientDeprecateEOF == 0 {
		if p, err := cl.ReadPacket(); err != nil || !IsEOF(p) {
			return nil, errors.New("mysqlwire: no EOF after the columns")
		}
	}
	for {
		p, err := cl.ReadPacket()
		if err != nil {
			return nil, err
		}
		if IsErr(p) {
			return nil, ParseErr(p)
		}
		if IsEOF(p) {
			if OKStatus(p)&ServerMoreResultsExists != 0 {
				return res, cl.drain()
			}
			return res, nil
		}
		if maxRows > 0 && len(res.Rows) >= maxRows {
			res.Truncated = true
			continue
		}
		rr := NewReader(p)
		row := make([]*string, len(res.Columns))
		for i := range row {
			s, null := rr.LenencString()
			if !null {
				v := s
				row[i] = &v
			}
		}
		if rr.Err() != nil {
			return nil, rr.Err()
		}
		res.Rows = append(res.Rows, row)
	}
}

// Exec runs one statement that returns no rows.
func (cl *Client) Exec(sql string) error {
	_, err := cl.Query(sql, 1)
	return err
}

// InitDB makes name the session's database (COM_INIT_DB, PAMv2's Phase 34):
// the name crosses as the command's data, never inside a statement, so
// nothing in it needs quoting.
func (cl *Client) InitDB(name string) error {
	cl.Seq = 0
	if err := cl.WritePacket(append([]byte{ComInitDB}, name...)); err != nil {
		return err
	}
	p, err := cl.ReadPacket()
	if err != nil {
		return err
	}
	switch {
	case IsErr(p):
		return ParseErr(p)
	case IsOK(p):
		return nil
	}
	return errors.New("mysqlwire: COM_INIT_DB answered neither OK nor ERR")
}

// MariaDB reports whether the server is MariaDB, whose statements for
// accounts, roles and passwords are not MySQL's (PAMv2's Phase 34): it says
// so in its version, "11.4.4-MariaDB…" (or "5.5.5-10.11.6-MariaDB…").
func (cl *Client) MariaDB() bool {
	return cl.Server != nil && strings.Contains(strings.ToLower(cl.Server.ServerVersion), "mariadb")
}

// drain reads and discards the results after the first, and refuses them.
func (cl *Client) drain() error {
	for {
		p, err := cl.ReadPacket()
		if err != nil {
			return err
		}
		if IsErr(p) {
			return ParseErr(p)
		}
		if (IsOK(p) || IsEOF(p)) && OKStatus(p)&ServerMoreResultsExists == 0 {
			return errors.New("mysqlwire: the statement answered more than one result")
		}
	}
}

// Close says goodbye and closes.
func (cl *Client) Close() error {
	cl.Seq = 0
	_ = cl.WritePacket([]byte{ComQuit})
	return cl.Net().Close()
}

// Addr is host:port.
func Addr(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }
