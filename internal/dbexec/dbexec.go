// Package dbexec is the db_query tool's primitive: one SQL statement on a
// PostgreSQL database, authenticated with a role credential the caller opened
// just in time. One statement per connection, no pooling, so what runs is
// exactly the statement policy allowed; a read-only mode wraps it in a READ
// ONLY transaction the server enforces; rows and bytes are bounded so a
// permitted `SELECT * FROM events` cannot flood the broker or a model's context.
package dbexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// escapeHatches are server-side capabilities a READ ONLY transaction does not
// stop and a brokered agent has no business reaching: executing programs or
// reading files on the database host, cross-database links, signalling other
// backends, reloading configuration, large-object import/export, and changing
// the role the statement runs as. They are refused before the statement is sent
// (gap G6). This is a tripwire for the obvious shape; the real control is a
// least-privilege role, which the manual requires.
var escapeHatches = []*regexp.Regexp{
	regexp.MustCompile(`(?is)\bCOPY\b.*\b(PROGRAM|FROM\s+PROGRAM|TO\s+PROGRAM)\b`),
	regexp.MustCompile(`(?i)\bpg_(read_file|read_binary_file|ls_dir|ls_logdir|ls_waldir|stat_file)\s*\(`),
	regexp.MustCompile(`(?i)\bdblink(_exec|_connect|_send_query)?\s*\(`),
	regexp.MustCompile(`(?i)\bpg_(terminate|cancel)_backend\s*\(`),
	regexp.MustCompile(`(?i)\bpg_reload_conf\s*\(`),
	regexp.MustCompile(`(?i)\blo_(import|export)\s*\(`),
	regexp.MustCompile(`(?i)\bSET\s+(LOCAL\s+|SESSION\s+)?(ROLE|SESSION\s+AUTHORIZATION)\b`),
	regexp.MustCompile(`(?i)\bALTER\s+SYSTEM\b`),
	regexp.MustCompile(`(?i)\bCREATE\s+EXTENSION\b`),
}

// ErrEscapeHatch is returned for a statement that matches escapeHatches.
var ErrEscapeHatch = errors.New("statement uses a server-side capability PAMvMCP does not broker (file, program, link, signal, role or configuration access)")

// RefusedByTripwire reports whether sql hits a built-in escape hatch.
func RefusedByTripwire(sql string) bool {
	for _, re := range escapeHatches {
		if re.MatchString(sql) {
			return true
		}
	}
	return false
}

// Config holds the connector settings.
type Config struct {
	// Timeout bounds the connect and the statement together (default 15s).
	Timeout time.Duration
	// MaxRows caps the rows returned (default 500); reading stops past it and
	// the result is marked truncated.
	MaxRows int
	// MaxBytes caps the encoded size of the rows kept (default 1 MiB); reading
	// stops past it and the result is marked truncated (gap G8).
	MaxBytes int
	// SSLMode is the libpq sslmode for the target leg (default "require").
	SSLMode string
}

// Result is a statement's outcome.
type Result struct {
	Columns   []string `json:"columns,omitempty"`
	Rows      [][]any  `json:"rows,omitempty"`
	RowCount  int      `json:"row_count"`
	Truncated bool     `json:"truncated"`
	// Command is the server's tag for a non-row statement ("UPDATE 3").
	Command string `json:"command,omitempty"`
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

func (c Config) sslmode() string {
	if c.SSLMode == "" {
		return "require"
	}
	return c.SSLMode
}

// Query runs one statement as user/secret on host:port/dbname. readOnly runs it
// inside a READ ONLY transaction, so a write is refused by the server itself,
// not by a parser's opinion of the SQL. A SQL error is returned as an error:
// unlike a shell command's exit code, a failed statement did nothing the agent
// should read a result from.
func (c Config) Query(ctx context.Context, host string, port int, dbname, user, secret, sql string, readOnly bool) (Result, error) {
	// Refusals that need no connection come first: exactly one statement (the
	// simple protocol would happily run several) and no server-side escape hatch.
	if strings.Count(strings.TrimRight(strings.TrimSpace(sql), ";"), ";") > 0 {
		return Result{}, errors.New("db_query runs exactly one statement")
	}
	if RefusedByTripwire(sql) {
		return Result{}, ErrEscapeHatch
	}
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return Result{}, err
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User, cfg.Password = host, uint16(port), dbname, user, secret // #nosec G115 -- validated 1..65535 by the API
	cfg.ConnectTimeout = c.timeout()
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol // one round trip; the statement is the whole message
	cfg.RuntimeParams["application_name"] = "pamvmcp db_query"
	if err := applySSLMode(cfg, c.sslmode()); err != nil {
		return Result{}, err
	}

	qctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	conn, err := pgx.ConnectConfig(qctx, cfg)
	if err != nil {
		return Result{}, fmt.Errorf("db auth failed: %w", redact(err, secret))
	}
	defer conn.Close(context.Background())

	access := "READ WRITE"
	if readOnly {
		access = "READ ONLY"
	}
	tx, err := conn.BeginTx(qctx, pgx.TxOptions{AccessMode: pgx.TxAccessMode(access)})
	if err != nil {
		return Result{}, fmt.Errorf("db begin: %w", err)
	}
	// The SERVER enforces the time bound too, so a statement that ignores the
	// client's cancel (or a connection that dies) does not keep running (gap G6).
	ms := c.timeout().Milliseconds()
	if _, err := tx.Exec(qctx, fmt.Sprintf("SET LOCAL statement_timeout = %d; SET LOCAL lock_timeout = %d", ms, ms)); err != nil {
		_ = tx.Rollback(context.Background())
		return Result{}, fmt.Errorf("db setup: %w", err)
	}
	rows, err := tx.Query(qctx, sql)
	if err != nil {
		_ = tx.Rollback(context.Background())
		return Result{}, fmt.Errorf("db query failed: %w", err)
	}
	res := Result{}
	for _, fd := range rows.FieldDescriptions() {
		res.Columns = append(res.Columns, fd.Name)
	}
	kept := 0
	for rows.Next() {
		if res.RowCount >= c.maxRows() {
			res.Truncated = true
			break
		}
		vals, err := rows.Values()
		if err != nil {
			rows.Close()
			_ = tx.Rollback(context.Background())
			return Result{}, fmt.Errorf("db read failed: %w", err)
		}
		row := jsonSafe(vals)
		enc, _ := json.Marshal(row)
		if kept+len(enc) > c.maxBytes() {
			res.Truncated = true
			break
		}
		kept += len(enc)
		res.Rows = append(res.Rows, row)
		res.RowCount++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		_ = tx.Rollback(context.Background())
		return Result{}, fmt.Errorf("db query failed: %w", err)
	}
	if res.Truncated {
		// Stop reading, keep what we have; the statement's side effects (if any)
		// are committed below exactly as they would be untruncated.
		_ = rows.Err()
	}
	if len(res.Columns) == 0 {
		res.Command = rows.CommandTag().String()
	}
	if err := tx.Commit(qctx); err != nil {
		return Result{}, fmt.Errorf("db commit: %w", err)
	}
	return res, nil
}

// jsonSafe renders pgx values as JSON-friendly values: bytes as base64 via the
// encoder, times as RFC 3339, everything else as the driver gave it.
func jsonSafe(vals []any) []any {
	out := make([]any, len(vals))
	for i, v := range vals {
		switch x := v.(type) {
		case time.Time:
			out[i] = x.UTC().Format(time.RFC3339Nano)
		case net.IP:
			out[i] = x.String()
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

// redact scrubs the secret from an error message, should a driver ever echo it.
func redact(err error, secret string) error {
	if secret == "" || !strings.Contains(err.Error(), secret) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), secret, "[redacted]"))
}

// applySSLMode mirrors libpq's sslmode on a parsed config.
func applySSLMode(cfg *pgx.ConnConfig, mode string) error {
	switch mode {
	case "disable":
		cfg.TLSConfig = nil
	case "require", "verify-full", "verify-ca":
		// pgx.ParseConfig("") yields a prefer-style config; re-parse with the mode
		// so the TLS config carries the right verification posture.
		c2, err := pgx.ParseConfig("sslmode=" + mode + " host=" + cfg.Host)
		if err != nil {
			return err
		}
		cfg.TLSConfig = c2.TLSConfig
	default:
		return fmt.Errorf("dbexec: unsupported sslmode %q", mode)
	}
	return nil
}
