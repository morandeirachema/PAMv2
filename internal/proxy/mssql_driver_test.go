package proxy_test

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestARealDriverAtTheGateway puts a real TDS client, go-mssqldb, at the SQL
// Server gateway's door (PAMv2's Phase 24). Every other test in this package
// signs in with a client written beside the gateway, which accepted whatever
// the gateway sent; this driver refused its first reply. A server answers
// PRELOGIN in a tabular-result packet (MS-TDS 2.2.4.1) and the gateway sent a
// PRELOGIN one, so no real client had ever got as far as its login. The server
// behind the gateway is still this package's stand-in here, which is why this
// runs everywhere; the same driver against a real SQL Server is
// TestMSSQLGatewayLive, in CI's mssql job.
func TestARealDriverAtTheGateway(t *testing.T) {
	guard, err := cmdguard.New([]string{`(?i)drop\s+table`})
	if err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]struct {
		encrypt string
		tls     bool
	}{
		"TLS on the person's leg":    {"true", true},
		"no TLS, and none asked for": {"disable", false},
	} {
		t.Run(name, func(t *testing.T) {
			st, v := memstore.New(), mustVault(t)
			fake := startFakeMSSQL(t, upstreamSecret)
			seedMSSQLTarget(t, st, v, fake.addr)
			cfg := proxy.MSSQLConfig{CommandGuard: guard}
			if mode.tls {
				cfg.ClientTLS = &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}, MinVersion: tls.VersionTLS12}
			}
			host, port, _ := net.SplitHostPort(serveMSSQLProxy(t, newMSSQLProxy(t, st, v, cfg)))
			open := func(key string) *sql.DB {
				t.Helper()
				db, err := sql.Open("sqlserver", fmt.Sprintf(
					"server=%s;port=%s;user id=sql_svc@sql-01;password=%s;database=orders;encrypt=%s;TrustServerCertificate=true;app name=a-real-driver;dial timeout=5;connection timeout=20",
					host, port, key, mode.encrypt))
				if err != nil {
					t.Fatal(err)
				}
				db.SetMaxOpenConns(1)
				t.Cleanup(func() { db.Close() })
				return db
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			db := open(proxyAPIKey)
			if err := db.PingContext(ctx); err != nil {
				t.Fatalf("a real driver could not sign in at the gateway: %v", err)
			}
			if fake.username() != "sql_svc" || fake.password() != upstreamSecret {
				t.Fatalf("the server was logged in to as %q with the vaulted password: %v", fake.username(), fake.password() == upstreamSecret)
			}
			if got := fake.loginFields(); got == nil || got.AppName != "a-real-driver" || got.Database != "orders" {
				t.Fatalf("the driver's own login fields did not reach the server: %+v", got)
			}
			if _, err := db.ExecContext(ctx, "UPDATE accounts SET seen = 1"); err != nil {
				t.Fatalf("a batch: %v", err)
			}
			if _, err := db.ExecContext(ctx, "UPDATE accounts SET seen = @p1", 2); err != nil {
				t.Fatalf("a parameterised call: %v", err)
			}
			// Refused as a batch and inside the call a driver wraps parameters
			// in, and said to the driver in an error it can read.
			for what, exec := range map[string]func() error{
				"a batch":              func() error { _, err := db.ExecContext(ctx, "DROP TABLE accounts"); return err },
				"a parameterised call": func() error { _, err := db.ExecContext(ctx, "IF @p1 = 1 DROP TABLE accounts", 1); return err },
			} {
				if err := exec(); err == nil || !strings.Contains(err.Error(), "blocked by policy") {
					t.Fatalf("a refused statement as %s: %v", what, err)
				}
			}
			if _, err := db.ExecContext(ctx, "UPDATE accounts SET seen = 3"); err != nil {
				t.Fatalf("the session after a refusal: %v", err)
			}
			var updates int
			for _, r := range fake.gotRequests() {
				if strings.Contains(r, "DROP TABLE") {
					t.Fatalf("a refused statement reached the server: %q", r)
				}
				if strings.Contains(r, "UPDATE accounts SET seen") {
					updates++
				}
			}
			if updates != 3 {
				t.Fatalf("the server saw %d of the three statements: %v", updates, fake.gotRequests())
			}
			db.Close()

			reached := len(fake.gotRequests())
			if err := open("not-the-pam-key").PingContext(ctx); err == nil {
				t.Fatal("a wrong PAM key signed a real driver in")
			}
			if len(fake.gotRequests()) != reached {
				t.Fatal("a wrong PAM key reached the server")
			}
		})
	}
}
