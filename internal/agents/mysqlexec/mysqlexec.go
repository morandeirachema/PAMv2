// Package mysqlexec runs db_query's one statement on a MySQL target (PAMv2's
// Phase 29): signed in as the vaulted account over TLS, with multi-statements
// not asked for, so the server itself refuses a second statement. A
// read_only statement is held three ways: it must be one that reads (its
// first word is SELECT, SHOW, DESCRIBE, EXPLAIN, WITH, TABLE or VALUES); the
// session's own access mode is read only, which survives the implicit commit
// a DDL statement makes before it runs (the review of 2026-12-16 found DROP
// TABLE ran past a read-only transaction alone); and it runs inside START
// TRANSACTION READ ONLY, rolled back.
package mysqlexec

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/dbexec"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
)

// Config bounds the leg.
type Config struct {
	Timeout time.Duration // the sign-in and the statement together; default 15s
	MaxRows int           // rows kept; default 500
	// Verify checks a target's certificate against the system's roots when
	// the target names no CA of its own; without it such a target's
	// certificate is trusted unchecked (PAM_DB_SSLMODE verify-full or
	// verify-ca turn it on, as for the postgres leg).
	Verify bool
}

// Leg is one target and account.
type Leg struct {
	Host     string
	Port     int
	Database string
	User     string
	Secret   string
	// CA, PEM, verifies the server; empty trusts any certificate (warned
	// of at start).
	CA []byte
}

// escapes are statements that reach the server's files, which a read-only
// transaction does not stop: INTO OUTFILE/DUMPFILE, LOAD DATA, LOAD_FILE().
// Matched on the statement with its comments made spaces, as the server
// reads it: LOAD_FILE/**/( passed the first version.
var escapes = regexp.MustCompile(`(?i)\binto\s+(outfile|dumpfile)\b|\bload\s+(data|xml)\b|\bload_file\s*\(`)

// comments are MySQL's three: /* */, -- to the end of the line, # to the
// end of the line.
var comments = regexp.MustCompile(`(?s)/\*.*?\*/|--[ \t][^\n]*|#[^\n]*`)

// reads is the first word of a statement that only reads.
var reads = map[string]bool{"SELECT": true, "SHOW": true, "DESCRIBE": true, "DESC": true, "EXPLAIN": true, "WITH": true, "TABLE": true, "VALUES": true}

// ErrEscape is a statement refused for reaching the server's files.
var ErrEscape = errors.New("db_query refuses a statement that reads or writes the server's files")

// Precheck refuses what needs no connection to refuse: a second statement,
// an executable comment (/*! … */, which the server runs and a reader takes
// for a comment), and a statement that reaches the server's files.
func Precheck(sql string) error {
	if err := dbexec.Precheck(sql); err != nil && !errors.Is(err, dbexec.ErrEscapeHatch) {
		return err
	}
	if strings.Contains(sql, "/*!") || strings.Contains(sql, "/*+") {
		return errors.New("db_query refuses a statement with an executable or hint comment")
	}
	if escapes.MatchString(Plain(sql)) {
		return ErrEscape
	}
	return nil
}

// Plain is sql with its comments made spaces.
func Plain(sql string) string { return comments.ReplaceAllString(sql, " ") }

// ReadsOnly reports whether sql's first word is one of a statement that
// only reads.
func ReadsOnly(sql string) bool {
	s := strings.TrimLeft(Plain(sql), " \t\r\n(")
	end := strings.IndexFunc(s, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') })
	if end < 0 {
		end = len(s)
	}
	return reads[strings.ToUpper(s[:end])]
}

// Query runs sql on the leg.
func (c Config) Query(ctx context.Context, leg Leg, sql string, readOnly bool) (dbexec.Result, error) {
	if err := Precheck(sql); err != nil {
		return dbexec.Result{}, err
	}
	if readOnly && !ReadsOnly(sql) {
		return dbexec.Result{}, errors.New("read_only runs a statement that reads (SELECT, SHOW, DESCRIBE, EXPLAIN, WITH, TABLE, VALUES): ask for read_write")
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	maxRows := c.MaxRows
	if maxRows <= 0 {
		maxRows = 500
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var tcfg *tls.Config
	if len(leg.CA) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(leg.CA) {
			return dbexec.Result{}, errors.New("the target's CA holds no certificate")
		}
		tcfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: leg.Host}
	} else if c.Verify {
		tcfg = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: leg.Host}
	}
	cl, err := mysqlwire.Dial(ctx, mysqlwire.DialConfig{Addr: mysqlwire.Addr(leg.Host, leg.Port), User: leg.User,
		Password: leg.Secret, Database: leg.Database, TLS: tcfg, Timeout: timeout})
	if err != nil {
		return dbexec.Result{}, err
	}
	defer cl.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = cl.Net().SetDeadline(dl)
	}
	if readOnly {
		for _, s := range []string{"SET SESSION TRANSACTION READ ONLY", "START TRANSACTION READ ONLY"} {
			if err := cl.Exec(s); err != nil {
				return dbexec.Result{}, err
			}
		}
		defer func() { _ = cl.Exec("ROLLBACK") }()
	}
	res, err := cl.Query(sql, maxRows)
	if err != nil {
		return dbexec.Result{}, err
	}
	out := dbexec.Result{Truncated: res.Truncated}
	if res.Columns == nil {
		out.Command = "OK " + itoa(res.Affected)
		return out, nil
	}
	out.Columns = res.Columns
	out.Rows = make([][]any, 0, len(res.Rows))
	for _, r := range res.Rows {
		row := make([]any, len(r))
		for i, v := range r {
			if v != nil {
				row[i] = *v
			}
		}
		out.Rows = append(out.Rows, row)
	}
	out.RowCount = len(out.Rows)
	return out, nil
}

// ValidHost is a host name or address with nothing else in it.
func ValidHost(h string) bool {
	return h != "" && len(h) <= 253 && !strings.ContainsAny(h, "/:\\ @?#") && !strings.ContainsFunc(h, func(r rune) bool { return r < 0x21 })
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
