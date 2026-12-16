package proxy_test

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/cmdguard"
	"github.com/morandeirachema/pamv2/internal/mysqlwire/mysqltest"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestMySQLGatewayLive is PAMv2's Phase 29 on the real thing: a real MySQL
// server behind the gateway (PAM_TEST_MYSQL_URL) and the real mysql client in
// front of it (PAM_TEST_MYSQL_CLIENT). The client signs in with the PAM key
// over TLS; the server, which knows only the vaulted password, runs the
// statement as the vaulted account; a statement the rules refuse never
// reaches it. CI's mysql job runs it.
func TestMySQLGatewayLive(t *testing.T) {
	live := mysqltest.RealServer(t)
	client := os.Getenv("PAM_TEST_MYSQL_CLIENT")
	if client == "" {
		t.Skip("PAM_TEST_MYSQL_CLIENT not set: no real mysql client")
	}
	live.Admin(t, "CREATE DATABASE IF NOT EXISTS pamtest", "CREATE TABLE IF NOT EXISTS pamtest.orders (id INT PRIMARY KEY, item VARCHAR(40))",
		"REPLACE INTO pamtest.orders VALUES (1, 'widget')")
	live.Account(t, "pam_gw", upstreamSecret, "SELECT, DELETE ON pamtest.*")
	st, v := memstore.New(), mustVault(t)
	ctx := context.Background()
	tg := &store.Target{Name: "my-01", Host: live.Host, Port: live.Port, OSType: "linux", Protocol: "mysql"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	cr := &store.Credential{TargetID: tg.ID, Username: "pam_gw", SecretType: "password"}
	if err := st.CreateCredential(ctx, cr); err != nil {
		t.Fatal(err)
	}
	enc, _ := v.Encrypt(ctx, upstreamSecret, store.CredentialAAD(tg.ID, cr.ID))
	if err := st.UpdateCredentialSecretEnc(ctx, cr.ID, enc); err != nil {
		t.Fatal(err)
	}
	guard, err := cmdguard.New([]string{`(?i)delete\s+from`})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveMySQLProxy(t, st, v, proxy.MySQLConfig{CommandGuard: guard}, false)
	host, port, _ := strings.Cut(addr, ":")
	run := func(sql string) (string, error) {
		out, err := exec.Command(client, "--protocol=TCP", "-h", host, "-P", port, "-u", "pam_gw@my-01", "--password="+proxyAPIKey, // #nosec G204 -- the test's own client
			"--ssl-mode=REQUIRED", "-D", "pamtest", "-N", "-B", "-e", sql).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	out, err := run("SELECT CURRENT_USER(), item FROM orders WHERE id = 1")
	if err != nil || !strings.Contains(out, "pam_gw@%") || !strings.Contains(out, "widget") {
		t.Fatalf("the real client through the gateway: %q %v", out, err)
	}
	out, err = run("DELETE FROM orders")
	if err == nil || !strings.Contains(out, "blocked by policy") {
		t.Fatalf("a refused statement: %q %v", out, err)
	}
	live.Admin(t) // the server is still there
	// The client warns on stderr about a password on its command line: the
	// count is the last line.
	if out, _ := run("SELECT COUNT(*) FROM orders"); out[strings.LastIndex(out, "\n")+1:] != "1" {
		t.Fatalf("the refused DELETE reached the server: %q rows", out)
	}
	if _, err := exec.Command(client, "--protocol=TCP", "-h", host, "-P", port, "-u", "pam_gw@my-01", "--password=not-the-key", // #nosec G204 -- as above
		"--ssl-mode=REQUIRED", "-e", "SELECT 1").CombinedOutput(); err == nil {
		t.Fatal("a wrong key signed in")
	}
	if !mysqlAuditHas(t, st, "db.query", "via:mysql", "SELECT CURRENT_USER(), item FROM orders WHERE id = 1") ||
		!mysqlAuditHas(t, st, "command.blocked", "via:mysql", "DELETE FROM orders") {
		t.Fatal("the statements are not on record")
	}
}
