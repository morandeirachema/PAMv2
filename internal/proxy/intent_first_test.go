package proxy_test

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// The intent before the action (PAMv2's Phase 6, step 3c): a discrete command
// in a brokered session runs only once its record is written, as an agent's
// call does. Each test fails exactly the row that must come first and proves
// the command never reached the host.

// TestSSHExecIsRecordedFirst: an `ssh target "cmd"` whose ssh.exec row cannot
// be written is not forwarded.
func TestSSHExecIsRecordedFirst(t *testing.T) {
	host, port := startUpstream(t, upstreamUser, upstreamSecret, targetOutput)
	st := &failingAuditStore{Store: memstore.New(), failAction: "ssh.exec"}
	v := mustVault(t)
	seedTarget(t, st, v, host, port)
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	client, err := dialProxy(t, serveProxy(t, px), upstreamUser+"@web-01", proxyAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	out, err := sess.CombinedOutput("uptime")
	if err == nil || strings.Contains(string(out), targetOutput) {
		t.Fatalf("a command without its record ran: %q %v", out, err)
	}
}

// TestWinRMCommandIsRecordedFirst: a WinRM command presents the credential to
// the host; when that use (credential.use) cannot be written it does not run.
func TestWinRMCommandIsRecordedFirst(t *testing.T) {
	st := &failingAuditStore{Store: memstore.New(), failAction: "credential.use"}
	v := mustVault(t)
	seedWinRMTarget(t, st, v)
	runner := &fakeWinRMRunner{out: "contoso\\Administrator\r\n"}
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	px, err := proxy.New(st, v, resolver, proxy.Config{HostKey: mustSigner(t), RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second, WinRMRunner: runner})
	if err != nil {
		t.Fatal(err)
	}
	client, err := dialProxy(t, serveProxy(t, px), "win-01", proxyAPIKey)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Shell(); err != nil {
		t.Fatalf("shell: %v", err)
	}
	_, _ = io.WriteString(stdin, "whoami\r\nexit\r\n")
	data, _ := io.ReadAll(stdout)
	_ = sess.Wait()
	if runner.lastCmd != "" || !strings.Contains(string(data), "command not run") {
		t.Fatalf("a WinRM command without its record ran %q: %q", runner.lastCmd, data)
	}
}

// TestDBStatementIsRecordedFirst: a PostgreSQL statement whose db.query row
// cannot be written is not forwarded; the operator is told and the session
// ends.
func TestDBStatementIsRecordedFirst(t *testing.T) {
	st := &failingAuditStore{Store: memstore.New(), failAction: "db.query"}
	v := mustVault(t)
	fake := startFakePostgres(t, upstreamSecret)
	seedPGTarget(t, st, v, fake.addr)
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	dbx, err := proxy.NewDB(st, v, resolver, proxy.DBConfig{RecordingDir: t.TempDir(), DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	fe, conn := openDBSession(t, serveDBProxy(t, dbx), "dbuser@pg-01", "appdb", proxyAPIKey)
	defer conn.Close()
	fe.Send(&pgproto3.Query{String: "SELECT 42"})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	msg, err := fe.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := msg.(*pgproto3.ErrorResponse); !ok || e.Severity != "FATAL" || !strings.Contains(e.Message, "audit log unavailable") {
		t.Fatalf("a statement without its record: got %T %+v", msg, msg)
	}
	for _, q := range fake.allQueries() {
		if strings.Contains(q, "SELECT 42") {
			t.Fatalf("a statement without its record reached the upstream: %q", q)
		}
	}
}

// TestMSSQLStatementIsRecordedFirst: the same on SQL Server.
func TestMSSQLStatementIsRecordedFirst(t *testing.T) {
	st := &failingAuditStore{Store: memstore.New(), failAction: "db.query"}
	v := mustVault(t)
	fake := startFakeMSSQL(t, upstreamSecret)
	seedMSSQLTarget(t, st, v, fake.addr)
	cli, _, err := dialMSSQLProxy(t, serveMSSQLProxy(t, newMSSQLProxy(t, st, v, proxy.MSSQLConfig{})), "sql_svc@sql-01", proxyAPIKey, "orders")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	resp, _ := cli.batch("SELECT 42")
	if msg, isErr := respHasError(resp); !isErr || !strings.Contains(msg, "audit log unavailable") {
		t.Fatalf("a statement without its record: %q (error=%v)", msg, isErr)
	}
	if reqs := fake.gotRequests(); len(reqs) != 0 {
		t.Fatalf("a statement without its record reached the upstream: %v", reqs)
	}
}
