package proxy_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// seedMySQLTarget creates a "my-01" mysql target at fake, with the vaulted
// password of its one account.
func seedMySQLTarget(t *testing.T, st store.Store, v *vault.Vault, fake *mysqltest.Server, protocol string) {
	t.Helper()
	ctx := context.Background()
	target := &store.Target{Name: "my-01", Host: fake.Host, Port: fake.Port, OSType: "linux", Protocol: protocol}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	cred := &store.Credential{TargetID: target.ID, Username: fake.User, SecretType: "password"}
	if err := st.CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	enc, err := v.Encrypt(ctx, upstreamSecret, store.CredentialAAD(target.ID, cred.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCredentialSecretEnc(ctx, cred.ID, enc); err != nil {
		t.Fatal(err)
	}
}

// serveMySQLProxy runs a gateway over st and v, with a certificate unless
// noTLS, and returns its address.
func serveMySQLProxy(t *testing.T, st store.Store, v *vault.Vault, cfg proxy.MySQLConfig, noTLS bool) string {
	t.Helper()
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RecordingDir == "" {
		cfg.RecordingDir = t.TempDir()
	}
	cfg.DialTimeout = 5 * time.Second
	if !noTLS {
		cfg.ClientTLS = &tls.Config{Certificates: []tls.Certificate{mysqltest.SelfSigned(t)}, MinVersion: tls.VersionTLS12}
	}
	my, err := proxy.NewMySQL(st, v, resolver, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = my.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String()
}

func dialMySQLGateway(addr, login, key string) (*mysqlwire.Client, error) {
	return mysqlwire.Dial(context.Background(), mysqlwire.DialConfig{Addr: addr, User: login, Password: key, Database: "orders"})
}

func mysqlAuditHas(t *testing.T, st store.Store, action string, needles ...string) bool {
	t.Helper()
	events, err := st.ListAudit(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Action != action {
			continue
		}
		all := true
		for _, n := range needles {
			all = all && strings.Contains(e.Detail, n)
		}
		if all {
			return true
		}
	}
	return false
}

// TestMySQLGatewayJITInjection is Phase 29's central claim: a person signs in
// with their PAM key, the server, which accepts only the vaulted password by
// its scramble, runs the statement, and the statement is on record first.
func TestMySQLGatewayJITInjection(t *testing.T) {
	for _, full := range []bool{false, true} {
		st, v := memstore.New(), mustVault(t)
		fake := mysqltest.Start(t, "app", upstreamSecret)
		fake.SetFullAuth(full)
		seedMySQLTarget(t, st, v, fake, "mysql")
		addr := serveMySQLProxy(t, st, v, proxy.MySQLConfig{}, false)
		cl, err := dialMySQLGateway(addr, "app@my-01", proxyAPIKey)
		if err != nil {
			t.Fatalf("full auth %v: signing in through the gateway: %v", full, err)
		}
		res, err := cl.Query("SELECT name FROM customers", 0)
		if err != nil || len(res.Rows) != 2 || *res.Rows[0][0] != "SELECT name FROM customers" {
			t.Fatalf("a query through the gateway: %+v %v", res, err)
		}
		cl.Close()
		if ok, refused := fake.SignIns(); ok != 1 || refused != 0 {
			t.Fatalf("the server saw %d sign-ins and %d refusals", ok, refused)
		}
		if q := fake.Queries(); len(q) != 1 || q[0] != "SELECT name FROM customers" {
			t.Fatalf("the server ran %q", q)
		}
		for deadline := time.Now().Add(5 * time.Second); !mysqlAuditHas(t, st, "db.session.end", "via:mysql") && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		}
		for _, want := range [][]string{
			{"db.session.start", "target:my-01", `db:"orders"`, "cred_user:app", "via:mysql"},
			{"db.query", "target:my-01 via:mysql", "SELECT name FROM customers"},
			{"session.record", "proto:mysql"},
			{"db.session.end", "via:mysql"},
		} {
			if !mysqlAuditHas(t, st, want[0], want[1:]...) {
				evs, _ := st.ListAudit(context.Background(), 50)
				for _, e := range evs {
					t.Logf("%s %s", e.Action, e.Detail)
				}
				t.Fatalf("no %s row with %q", want[0], want[1:])
			}
		}
	}
}

// TestMySQLGatewayRefusesBeforeTheTarget: a wrong key, a gateway with no
// certificate (the key would cross in the clear), and a target of another
// protocol are refused, and the server is never signed in to.
func TestMySQLGatewayRefusesBeforeTheTarget(t *testing.T) {
	st, v := memstore.New(), mustVault(t)
	fake := mysqltest.Start(t, "app", upstreamSecret)
	seedMySQLTarget(t, st, v, fake, "mysql")
	addr := serveMySQLProxy(t, st, v, proxy.MySQLConfig{}, false)
	var se *mysqlwire.ServerError
	if _, err := dialMySQLGateway(addr, "app@my-01", "not-the-pam-key"); !errors.As(err, &se) || se.Code != 1045 {
		t.Fatalf("a wrong key: %v", err)
	}
	plain := serveMySQLProxy(t, st, v, proxy.MySQLConfig{}, true)
	if _, err := dialMySQLGateway(plain, "app@my-01", proxyAPIKey); err == nil || !strings.Contains(err.Error(), "does not offer TLS") {
		t.Fatalf("a gateway with no certificate: %v", err)
	}
	st2, v2 := memstore.New(), mustVault(t)
	seedMySQLTarget(t, st2, v2, fake, "postgres")
	other := serveMySQLProxy(t, st2, v2, proxy.MySQLConfig{}, false)
	if _, err := dialMySQLGateway(other, "app@my-01", proxyAPIKey); !errors.As(err, &se) || !strings.Contains(se.Message, "not a mysql target") {
		t.Fatalf("a postgres target at the MySQL gateway: %v", err)
	}
	if ok, refused := fake.SignIns(); ok != 0 || refused != 0 {
		t.Fatalf("the server was reached: %d sign-ins, %d refusals", ok, refused)
	}
	if !mysqlAuditHas(t, st, "proxy.auth_failed", "proto:mysql") {
		t.Fatal("the wrong key is not on record")
	}
}

// TestMySQLGatewayCommandControl: a statement the rules refuse never reaches
// the server and the session goes on; signing in again as somebody else
// (COM_CHANGE_USER) is refused; a prepared statement is on record with its
// text when prepared and when executed, and one the rules refuse is never
// prepared.
func TestMySQLGatewayCommandControl(t *testing.T) {
	st, v := memstore.New(), mustVault(t)
	fake := mysqltest.Start(t, "app", upstreamSecret)
	seedMySQLTarget(t, st, v, fake, "mysql")
	guard, err := cmdguard.New([]string{`(?i)drop\s+table`})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveMySQLProxy(t, st, v, proxy.MySQLConfig{CommandGuard: guard}, false)
	cl, err := dialMySQLGateway(addr, "app@my-01", proxyAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	var se *mysqlwire.ServerError
	if _, err := cl.Query("DROP TABLE accounts", 0); !errors.As(err, &se) || se.Code != 1227 || !strings.Contains(se.Message, "blocked by policy") {
		t.Fatalf("a blocked statement: %v", err)
	}
	if _, err := cl.Query("SELECT 1", 0); err != nil {
		t.Fatalf("the session after a refusal: %v", err)
	}
	// COM_CHANGE_USER.
	cl.Seq = 0
	if err := cl.WritePacket(append([]byte{mysqlwire.ComChangeUser}, "root\x00"...)); err != nil {
		t.Fatal(err)
	}
	if p, err := cl.ReadPacket(); err != nil || !mysqlwire.IsErr(p) || !strings.Contains(mysqlwire.ParseErr(p).Message, "com_change_user") {
		t.Fatalf("COM_CHANGE_USER: %q %v", p, err)
	}
	// Commands nobody listed are refused (the review of 2026-12-16 found
	// COM_REFRESH passed on), and so is SQL's KILL.
	for _, c := range []struct {
		payload []byte
		says    string
	}{
		{[]byte{0x07, 0x01}, "com_refresh"},
		{[]byte{0x08}, "com_shutdown"},
		{[]byte{0x2a, 0x00}, "command_0x2a"},
		{append([]byte{mysqlwire.ComQuery}, " /* x */ KILL QUERY 7"...), "KILL"},
	} {
		cl.Seq = 0
		if err := cl.WritePacket(c.payload); err != nil {
			t.Fatal(err)
		}
		if p, err := cl.ReadPacket(); err != nil || !mysqlwire.IsErr(p) || !strings.Contains(mysqlwire.ParseErr(p).Message, c.says) {
			t.Fatalf("%q: %q %v", c.payload, p, err)
		}
	}
	if _, err := cl.Query("SELECT 2", 0); err != nil {
		t.Fatalf("the session after the refusals: %v", err)
	}
	// A prepared statement, and one refused.
	prepare := func(sql string) []byte {
		cl.Seq = 0
		if err := cl.WritePacket(append([]byte{mysqlwire.ComStmtPrepare}, sql...)); err != nil {
			t.Fatal(err)
		}
		p, err := cl.ReadPacket()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := prepare("DROP TABLE accounts"); !mysqlwire.IsErr(p) {
		t.Fatalf("a refused statement was prepared: %q", p)
	}
	p := prepare("SELECT * FROM orders WHERE id = ?")
	if p[0] != 0x00 {
		t.Fatalf("PREPARE: %q", p)
	}
	id := binary.LittleEndian.Uint32(p[1:5])
	cl.Seq = 0
	exec := append([]byte{mysqlwire.ComStmtExecute}, binary.LittleEndian.AppendUint32(nil, id)...)
	exec = append(exec, 0, 1, 0, 0, 0)
	if err := cl.WritePacket(exec); err != nil {
		t.Fatal(err)
	}
	if p, err := cl.ReadPacket(); err != nil || !mysqlwire.IsOK(p) {
		t.Fatalf("EXECUTE: %q %v", p, err)
	}
	for _, q := range fake.Queries() {
		if strings.Contains(strings.ToUpper(q), "DROP") || strings.Contains(strings.ToUpper(q), "KILL") {
			t.Fatalf("a refused statement reached the server: %q", q)
		}
	}
	// A database the rules refuse, named at sign-in, never reaches the server.
	before := len(fake.Queries())
	if _, err := mysqlwire.Dial(context.Background(), mysqlwire.DialConfig{Addr: addr, User: "app@my-01", Password: proxyAPIKey, Database: "drop table x"}); err == nil {
		t.Fatal("a sign-in naming a refused database went through")
	}
	if ok, _ := fake.SignIns(); ok != 1 || len(fake.Queries()) != before {
		t.Fatalf("the refused sign-in reached the server: %d sign-ins", ok)
	}
	for _, want := range [][]string{
		{"command.blocked", "via:mysql", "DROP TABLE accounts"},
		{"command.blocked", "pattern:com_change_user"},
		{"db.query", "PREPARE SELECT * FROM orders WHERE id = ?"},
		{"db.query", "EXECUTE ", ": SELECT * FROM orders WHERE id = ?"},
	} {
		if !mysqlAuditHas(t, st, want[0], want[1:]...) {
			t.Fatalf("no %s row with %q", want[0], want[1:])
		}
	}
}
