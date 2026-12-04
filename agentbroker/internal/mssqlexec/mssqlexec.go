// Package mssqlexec is db_query's SQL Server leg (Phase 42): one statement on
// a SQL Server database, authenticated with a SQL login whose password the
// caller opened just in time. One connection per call, no pooling, SQL
// authentication only (a `DOMAIN\user` name, which the driver would turn into
// NTLM, is refused), TLS on every byte of the session.
//
// T-SQL needs no separator between statements, so counting semicolons proves
// nothing. The server's own parser decides instead: the batch is compiled
// under SET SHOWPLAN_XML ON, which runs nothing, and only a plan of exactly one
// data statement of an allowed type (SELECT for read_only; SELECT, SELECT
// INTO, INSERT, UPDATE, DELETE or MERGE for read_write) is then executed, on
// the same connection, as one SQL batch.
//
// SQL Server has no read-only transaction, so read_only is held by the server
// in three other ways: the statement runs as a dedicated read-only database
// user (EXECUTE AS USER ... WITH NO REVERT, before the plan is even asked
// for), the login asks ApplicationIntent=ReadOnly (an availability group's
// listener routes it to a readable secondary, which refuses every write), and
// the transaction is rolled back whatever the statement did.
package mssqlexec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode"

	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
	"github.com/morandeirachema/pamv2/agentbroker/internal/dbexec"
)

// TLS postures toward mssql targets (PAM_MSSQL_TLS). There is no plaintext one:
// the login carries the password, and TDS only obfuscates it.
const (
	// TLSVerify encrypts the whole session after the prelogin and verifies the
	// server's certificate and name against the target's CA (or the system
	// roots). The default.
	TLSVerify = "verify"
	// TLSStrict is TDS 8.0: TLS before the first TDS byte, verified the same
	// way (SQL Server 2022 and later).
	TLSStrict = "strict"
	// TLSRequire encrypts but does not verify the certificate, for a server
	// still on its self-signed fallback; a machine in the middle could collect
	// the password, so the binary warns at startup.
	TLSRequire = "require"
)

// ValidTLSMode reports whether s is a PAM_MSSQL_TLS value.
func ValidTLSMode(s string) bool { return s == TLSVerify || s == TLSStrict || s == TLSRequire }

// attentionGrace is how long past the call's deadline a network read may
// still wait: the time the driver gives the server to acknowledge an
// attention.
const attentionGrace = 5 * time.Second

// selectWithoutQuery is the type the server's plan gives a SELECT that reads
// no table (SELECT USER_NAME(), SELECT 1): a read, answered with rows like any
// SELECT. Seen on SQL Server 2022 in the first live run (2026-11-16).
const selectWithoutQuery = "SELECT WITHOUT QUERY"

// Statement types db_query runs, as the server's plan names them.
var (
	readTypes  = map[string]bool{"SELECT": true, selectWithoutQuery: true}
	writeTypes = map[string]bool{"SELECT": true, selectWithoutQuery: true, "SELECT INTO": true, "INSERT": true, "UPDATE": true, "DELETE": true, "MERGE": true}
)

// returnsRows reports whether a statement of this type answers a result set.
func returnsRows(stype string) bool { return stype == "SELECT" || stype == selectWithoutQuery }

// escapeHatches are what can hide inside an allowed data statement and reach
// past the database: ad hoc distributed queries and linked servers
// (OPENROWSET, OPENDATASOURCE, OPENQUERY, which also read files on the host
// with BULK), the functions that read trace, audit and extended-event files,
// and the obvious shape of program execution, configuration and role change.
// Refused before anything is opened. Like dbexec's list it is a tripwire for
// the obvious shape: the controls are the plan's statement type and a
// least-privilege login and reader.
var escapeHatches = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bOPEN(ROWSET|DATASOURCE|QUERY)\s*\(`),
	regexp.MustCompile(`(?i)\bBULK\s+INSERT\b`),
	regexp.MustCompile(`(?i)\bfn_(xe_file_target_read_file|get_audit_file|trace_gettable|dblog|dump_dblog)\s*\(`),
	regexp.MustCompile(`(?i)\bxp_(cmdshell|dirtree|fileexist|subdirs|regread|regwrite|instance_regread|servicecontrol)\b`),
	regexp.MustCompile(`(?i)\bsp_(OA\w+|configure|execute_external_script|addlinkedserver|addlinkedsrvlogin|setapprole|addsrvrolemember)\b`),
	regexp.MustCompile(`(?i)\bRECONFIGURE\b`),
	regexp.MustCompile(`(?i)\bEXEC(UTE)?\s+AS\b|\bSETUSER\b|\bREVERT\b`),
	regexp.MustCompile(`(?i)\bCREATE\s+ASSEMBLY\b`),
}

// ErrEscapeHatch is returned for a statement that matches escapeHatches.
var ErrEscapeHatch = errors.New("statement uses a server-side capability PAMvMCP does not broker (distributed query, file, program, configuration or role access)")

// Precheck refuses what needs no connection to refuse: an empty statement, a
// control character other than tab and line breaks, and the escape hatches.
func Precheck(sql string) error {
	if strings.TrimSpace(sql) == "" {
		return errors.New("db_query needs a statement")
	}
	if strings.ContainsFunc(sql, func(r rune) bool { return unicode.IsControl(r) && r != '\t' && r != '\n' && r != '\r' }) {
		return errors.New("statement holds a control character")
	}
	for _, re := range escapeHatches {
		if re.MatchString(sql) {
			return ErrEscapeHatch
		}
	}
	return nil
}

// Config holds the connector settings: db_query's bounds (PAM_DB_TIMEOUT_SEC,
// PAM_DB_MAX_ROWS), shared with the PostgreSQL leg, and the TLS posture.
type Config struct {
	// Timeout bounds the connect and the statement together (default 15s).
	Timeout time.Duration
	// MaxRows caps the rows returned (default 500), MaxBytes their encoded
	// size (default 1 MiB); reading stops past either and the result is
	// marked truncated.
	MaxRows  int
	MaxBytes int
	// TLS is TLSVerify (default), TLSStrict or TLSRequire.
	TLS string
}

func (c Config) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 15 * time.Second
	}
	return c.Timeout
}

func (c Config) maxRows() int {
	if c.MaxRows <= 0 {
		return 500
	}
	return c.MaxRows
}

func (c Config) maxBytes() int {
	if c.MaxBytes <= 0 {
		return 1 << 20
	}
	return c.MaxBytes
}

func (c Config) tlsMode() string {
	if c.TLS == "" {
		return TLSVerify
	}
	return c.TLS
}

// Leg is one connection to a target database.
type Leg struct {
	Host     string
	Port     int
	Database string
	// User is the SQL login, Secret its password.
	User   string
	Secret string
	// ReadAs is the database user a read_only statement runs as.
	ReadAs string
	// CA is the PEM bundle the server's certificate must chain to; empty
	// trusts the system roots.
	CA []byte
	// App is the application name the server shows in sys.dm_exec_sessions;
	// empty means "pamvmcp db_query".
	App string
	// Minted is a login made for this call alone (Phase 60): it holds only
	// its template role's rights, so read_only runs with them, without
	// EXECUTE AS; the plan check and the rollback hold as always.
	Minted bool
}

// hostRE is a DNS name: no instance (`host\instance`), port, path or space.
var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// ValidHost reports whether s may be an mssql target's host: an IP address or
// a DNS name. A named instance is reached by its port, never through the SQL
// Server Browser.
func ValidHost(s string) bool {
	return net.ParseIP(s) != nil || (len(s) <= 253 && hostRE.MatchString(s))
}

// ValidLogin reports whether s may be the SQL login of an mssql credential:
// 1 to 128 characters, no control character, and no backslash, which would make
// the driver attempt Windows (NTLM) authentication instead of SQL
// authentication.
func ValidLogin(s string) bool {
	return s != "" && len(s) <= 128 && !strings.ContainsRune(s, '\\') && !strings.ContainsFunc(s, unicode.IsControl)
}

// readAsRE is the shape of the read-only user's name, which PAMvMCP puts into
// EXECUTE AS USER: a plain identifier.
var readAsRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// ValidReadAs reports whether s may name the database user an mssql
// credential's read_only statements run as: a plain identifier and none of the
// built-in principals (dbo owns the database, guest is everyone, sys and
// INFORMATION_SCHEMA are not users one runs as).
func ValidReadAs(s string) bool {
	if !readAsRE.MatchString(s) {
		return false
	}
	switch strings.ToLower(s) {
	case "dbo", "guest", "sys", "information_schema":
		return false
	}
	return true
}

// ValidateCA checks a target's CA bundle: empty, or at least one PEM
// certificate.
func ValidateCA(ca []byte) error {
	_, err := caPool(ca)
	return err
}

func caPool(ca []byte) (*x509.CertPool, error) {
	if len(ca) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("mssql: the CA bundle holds no PEM certificate")
	}
	return pool, nil
}

// dsn builds the driver's settings for one leg. Every field is set here, from
// the leg alone: nothing is parsed from a connection string, nothing comes
// from the environment.
func (c Config) dsn(leg Leg, readOnly bool) (msdsn.Config, error) {
	pool, err := caPool(leg.CA)
	if err != nil {
		return msdsn.Config{}, err
	}
	mode := c.tlsMode()
	if !ValidTLSMode(mode) {
		return msdsn.Config{}, fmt.Errorf("mssql: unsupported TLS mode %q", mode)
	}
	if !ValidLogin(leg.User) {
		return msdsn.Config{}, errors.New("mssql: the credential's login is not a SQL login")
	}
	if leg.Port < 1 || leg.Port > 65535 {
		return msdsn.Config{}, errors.New("mssql: port must be 1-65535")
	}
	tc := &tls.Config{
		ServerName: leg.Host,
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
		// The driver's own setting: SQL Server expects one TLS record per
		// TDS packet.
		DynamicRecordSizingDisabled: true,
	}
	enc := msdsn.Encryption(msdsn.EncryptionRequired)
	switch mode {
	case TLSStrict:
		enc = msdsn.EncryptionStrict
	case TLSRequire:
		tc.InsecureSkipVerify = true // #nosec G402 -- PAM_MSSQL_TLS=require, opted into and warned about at startup
	}
	app := leg.App
	if app == "" {
		app = "pamvmcp db_query"
	}
	return msdsn.Config{
		Host:     leg.Host,
		Port:     uint64(leg.Port), // #nosec G115 -- 1..65535, checked above
		Database: leg.Database,
		User:     leg.User,
		Password: leg.Secret,
		// The whole session under TLS; a server that offers less is refused
		// before the login is sent.
		Encryption:             enc,
		TLSConfig:              tc,
		TrustServerCertificate: mode == TLSRequire,
		ReadOnlyIntent:         readOnly,
		AppName:                app,
		Workstation:            "pamvmcp",
		Protocols:              []string{"tcp"},
		DialTimeout:            c.timeout(),
		// Each network read's own deadline is a backstop past the call's:
		// at the call's deadline the driver sends an attention, which tells
		// the server to stop the statement, and waits for its answer.
		ConnTimeout: c.timeout() + attentionGrace,
		// A statement that met a broken connection is never run again.
		DisableRetry: true,
	}, nil
}

// Query runs one statement as leg.User on leg's database. readOnly runs it as
// leg.ReadAs, asks ApplicationIntent=ReadOnly and rolls it back; otherwise it
// commits. The statement is compiled under SHOWPLAN_XML first and runs only if
// the server parsed exactly one statement of a type the mode allows. A SQL
// error is returned as an error, as dbexec's is.
func (c Config) Query(ctx context.Context, leg Leg, query string, readOnly bool) (dbexec.Result, error) {
	if err := Precheck(query); err != nil {
		return dbexec.Result{}, err
	}
	if readOnly && !leg.Minted && !ValidReadAs(leg.ReadAs) {
		return dbexec.Result{}, errors.New("this credential names no read-only user, so read_only cannot run on it")
	}
	cfg, err := c.dsn(leg, readOnly)
	if err != nil {
		return dbexec.Result{}, err
	}
	qctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	db := sql.OpenDB(mssql.NewConnectorConfig(cfg))
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(qctx)
	if err != nil {
		return dbexec.Result{}, fmt.Errorf("db auth failed: %w", redact(err, leg.Secret))
	}
	defer conn.Close()

	// The session: a runtime error aborts and rolls back the transaction, a
	// lock wait ends with the call, and a deadlock picks this session as its
	// victim, never the application's. SQL Server has no server-side
	// statement timeout; the driver cancels at the deadline with an attention.
	setup := fmt.Sprintf("SET XACT_ABORT ON; SET NOCOUNT OFF; SET IMPLICIT_TRANSACTIONS OFF; SET DEADLOCK_PRIORITY LOW; SET LOCK_TIMEOUT %d;", c.timeout().Milliseconds())
	if readOnly && !leg.Minted {
		// Before the plan is asked for, so even compiling the statement is
		// done with the reader's privileges; NO REVERT, so nothing on this
		// connection can step back to the login's.
		setup += " EXECUTE AS USER = N'" + leg.ReadAs + "' WITH NO REVERT;"
	}
	if _, err := conn.ExecContext(qctx, setup); err != nil {
		return dbexec.Result{}, fmt.Errorf("db setup: %w", redact(err, leg.Secret))
	}
	// A leading line break: the driver sends a text with none, made of one
	// name, as a stored-procedure call instead of a batch.
	batch := "\n" + query // #nosec G202 -- the agent's statement is the query; the server's own plan admits it (planStatement) before it runs
	stype, err := planStatement(qctx, conn, batch, readOnly)
	if err != nil {
		return dbexec.Result{}, err
	}
	if _, err := conn.ExecContext(qctx, "BEGIN TRANSACTION"); err != nil {
		return dbexec.Result{}, fmt.Errorf("db begin: %w", err)
	}
	var res dbexec.Result
	if returnsRows(stype) {
		res, err = c.readRows(qctx, conn, batch, readOnly)
	} else {
		var r sql.Result
		if r, err = conn.ExecContext(qctx, batch); err == nil {
			n, _ := r.RowsAffected()
			res.Command = fmt.Sprintf("%s %d", stype, n)
		}
	}
	if err != nil {
		// The connection closes with the transaction open; the server rolls
		// it back.
		return dbexec.Result{}, fmt.Errorf("db query failed: %w", err)
	}
	end := "COMMIT TRANSACTION"
	if readOnly {
		end = "IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION"
	}
	if _, err := conn.ExecContext(qctx, end); err != nil {
		return dbexec.Result{}, fmt.Errorf("db commit: %w", err)
	}
	return res, nil
}

// planStatement compiles batch under SHOWPLAN_XML, which executes nothing,
// and returns the type of its one statement, or refuses it.
func planStatement(ctx context.Context, conn *sql.Conn, batch string, readOnly bool) (string, error) {
	if _, err := conn.ExecContext(ctx, "SET SHOWPLAN_XML ON"); err != nil {
		return "", fmt.Errorf("db plan: %w", hint(err))
	}
	rows, err := conn.QueryContext(ctx, batch)
	if err != nil {
		return "", fmt.Errorf("db plan: %w", hint(err))
	}
	var stmts []PlanStatement
	for {
		for rows.Next() {
			var doc string
			if err := rows.Scan(&doc); err != nil {
				rows.Close()
				return "", fmt.Errorf("db plan: %w", err)
			}
			s, err := ParsePlan(doc)
			if err != nil {
				rows.Close()
				return "", err
			}
			stmts = append(stmts, s...)
		}
		if !rows.NextResultSet() {
			break
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return "", fmt.Errorf("db plan: %w", hint(err))
	}
	if err := rows.Close(); err != nil {
		return "", fmt.Errorf("db plan: %w", hint(err))
	}
	if _, err := conn.ExecContext(ctx, "SET SHOWPLAN_XML OFF"); err != nil {
		return "", fmt.Errorf("db plan: %w", err)
	}
	return CheckPlan(stmts, readOnly)
}

// hint names the grant a missing SHOWPLAN permission (error 262) calls for.
func hint(err error) error {
	var me mssql.Error
	// 262 is any "<permission> permission denied in database"; only the
	// SHOWPLAN one is fixed by a GRANT SHOWPLAN.
	if errors.As(err, &me) && me.Number == 262 && strings.Contains(strings.ToUpper(me.Message), "SHOWPLAN") {
		return fmt.Errorf("%w (db_query compiles every statement under SHOWPLAN_XML first: GRANT SHOWPLAN to the login's user and to the read-only user)", err)
	}
	return err
}

// readRows runs a SELECT and keeps what fits the bounds. Past a bound a
// read_only statement is cancelled (it is rolled back anyway); a read_write
// one is read to its end, unkept, so it completes exactly as it would
// untruncated before it is committed.
func (c Config) readRows(ctx context.Context, conn *sql.Conn, batch string, readOnly bool) (dbexec.Result, error) {
	rows, err := conn.QueryContext(ctx, batch)
	if err != nil {
		return dbexec.Result{}, err
	}
	defer rows.Close()
	types, err := rows.ColumnTypes()
	if err != nil {
		return dbexec.Result{}, err
	}
	res := dbexec.Result{Columns: make([]string, len(types))}
	for i, t := range types {
		res.Columns[i] = t.Name()
	}
	vals := make([]any, len(types))
	ptrs := make([]any, len(types))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	kept := 0
	for rows.Next() {
		if res.RowCount >= c.maxRows() {
			res.Truncated = true
			break
		}
		if err := rows.Scan(ptrs...); err != nil {
			return dbexec.Result{}, err
		}
		row := jsonSafe(vals, types)
		enc, _ := json.Marshal(row)
		if kept+len(enc) > c.maxBytes() {
			res.Truncated = true
			break
		}
		kept += len(enc)
		res.Rows = append(res.Rows, row)
		res.RowCount++
	}
	if res.Truncated && !readOnly {
		for rows.Next() {
		}
	}
	if err := rows.Err(); err != nil {
		return dbexec.Result{}, err
	}
	if err := rows.Close(); err != nil {
		return dbexec.Result{}, err
	}
	return res, nil
}

// jsonSafe renders driver values as JSON-friendly values: exact numerics as
// their decimal text, a uniqueidentifier in its canonical form, times as RFC
// 3339, other bytes as base64 through the encoder.
func jsonSafe(vals []any, types []*sql.ColumnType) []any {
	out := make([]any, len(vals))
	for i, v := range vals {
		switch x := v.(type) {
		case time.Time:
			out[i] = x.UTC().Format(time.RFC3339Nano)
		case []byte:
			switch types[i].DatabaseTypeName() {
			case "DECIMAL", "NUMERIC", "MONEY", "SMALLMONEY":
				out[i] = string(x)
			case "UNIQUEIDENTIFIER":
				var u mssql.UniqueIdentifier
				if u.Scan(x) == nil {
					out[i] = u.String()
				} else {
					out[i] = x
				}
			default:
				out[i] = x
			}
		default:
			if _, err := json.Marshal(v); err != nil {
				out[i] = fmt.Sprint(v)
			} else {
				out[i] = v
			}
		}
	}
	return out
}

// PlanStatement is one top-level statement of a showplan: its element
// (StmtSimple, StmtCond, StmtCursor, StmtReceive, StmtUseDb) and its
// StatementType ("SELECT", "UPDATE", "EXECUTE PROC", …).
type PlanStatement struct {
	Element string
	Type    string
}

// nsShowplan is the showplan schema's namespace.
const nsShowplan = "http://schemas.microsoft.com/sqlserver/2004/07/showplan"

// maxPlanBytes bounds one showplan document; a bigger one is refused, never
// half-read.
const maxPlanBytes = 8 << 20

// ParsePlan returns the top-level statements of one SHOWPLAN_XML document
// (ShowPlanXML/BatchSequence/Batch/Statements/*). The document is parsed
// strictly; a DOCTYPE, an element outside the showplan namespace on that path,
// or a root that is not ShowPlanXML is an error. Nested statements (an IF's
// branches, a procedure's body) are not top-level and are not returned.
func ParsePlan(doc string) ([]PlanStatement, error) {
	if len(doc) > maxPlanBytes {
		return nil, errors.New("db plan: the server's plan is too large to check")
	}
	dec := xml.NewDecoder(strings.NewReader(doc))
	dec.Strict = true
	// The driver has already decoded the server's UTF-16; a declaration that
	// still says so describes text that is now a Go string.
	dec.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
		switch strings.ToLower(label) {
		case "utf-16", "utf-16le", "unicode":
			return in, nil
		}
		return nil, fmt.Errorf("db plan: unexpected encoding %q", label)
	}
	var path []string
	var out []PlanStatement
	root := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("db plan: %w", err)
		}
		switch e := tok.(type) {
		case xml.Directive:
			return nil, errors.New("db plan: a document type in the server's plan")
		case xml.StartElement:
			path = append(path, e.Name.Local)
			if len(path) <= 5 && e.Name.Space != nsShowplan {
				return nil, fmt.Errorf("db plan: unexpected element %q", e.Name.Local)
			}
			switch len(path) {
			case 1:
				if e.Name.Local != "ShowPlanXML" || root {
					return nil, errors.New("db plan: not a showplan")
				}
				root = true
			case 5:
				if path[1] == "BatchSequence" && path[2] == "Batch" && path[3] == "Statements" {
					st := PlanStatement{Element: e.Name.Local}
					for _, a := range e.Attr {
						if a.Name.Local == "StatementType" {
							st.Type = strings.ToUpper(strings.TrimSpace(a.Value))
						}
					}
					out = append(out, st)
				}
			}
		case xml.EndElement:
			path = path[:len(path)-1]
		}
	}
	if !root {
		return nil, errors.New("db plan: not a showplan")
	}
	return out, nil
}

// CheckPlan admits exactly one simple statement of a type the mode allows and
// returns its type.
func CheckPlan(stmts []PlanStatement, readOnly bool) (string, error) {
	switch {
	case len(stmts) == 0:
		return "", errors.New("db_query runs exactly one statement; the server found none")
	case len(stmts) > 1:
		return "", fmt.Errorf("db_query runs exactly one statement; the server's parse found %d", len(stmts))
	}
	s := stmts[0]
	allowed := writeTypes
	if readOnly {
		allowed = readTypes
	}
	if s.Element != "StmtSimple" || !allowed[s.Type] {
		kind := s.Type
		if s.Element != "StmtSimple" {
			kind = s.Element
		}
		if readOnly && writeTypes[s.Type] {
			return "", fmt.Errorf("a read_only call runs a SELECT; the server parsed %s", kind)
		}
		return "", fmt.Errorf("db_query on SQL Server runs SELECT, SELECT INTO, INSERT, UPDATE, DELETE or MERGE; the server parsed %s", kind)
	}
	return s.Type, nil
}

// redact scrubs the secret from an error message, should a driver ever echo it.
func redact(err error, secret string) error {
	if secret == "" || !strings.Contains(err.Error(), secret) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), secret, "[redacted]"))
}
