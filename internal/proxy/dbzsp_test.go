package proxy_test

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/proxy"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/testutil"
	"github.com/morandeirachema/pamv2/internal/vault"
)

const provisionerSecret = "the-provisioner-password"

var createRoleRE = regexp.MustCompile(`CREATE ROLE "([^"]+)" WITH LOGIN PASSWORD '([^']+)' VALID UNTIL '([^']+)'`)
var dropRoleRE = regexp.MustCompile(`DROP ROLE "([^"]+)"`)

// fakePGProvisioner is a dedicated fake upstream for Zero Standing Privilege
// database tests (Phase 129) — distinct from fakePostgres (which accepts
// exactly one fixed password) because a ZSP session authenticates twice with
// two DIFFERENT, dynamically-generated credentials in one test run: the
// provisioner's own real password, then the ephemeral role's random one,
// parsed straight out of the CREATE ROLE statement the proxy issues.
type fakePGProvisioner struct {
	addr string
	mu   sync.Mutex
	// creds holds every (user -> password) pair currently valid: the
	// provisioner (seeded up front) plus any role a CREATE ROLE query mints,
	// removed again once a matching DROP ROLE arrives.
	creds       map[string]string
	queries     []string
	createdRole string // most recent CREATE ROLE's role name, for assertions
	droppedRole string // most recent DROP ROLE's role name, for assertions
	// refused records every login this fake turned away, with what it was
	// sent and what it held at that moment. A CI run of 2026-12-14 failed
	// here once with "password authentication failed" for a role the fake
	// had just created, and nothing in the log said which half was wrong;
	// logRefusalsOnFailure prints these so the next such failure does. Every
	// value is this test's own (a fixed test password, or a role password
	// minted for a fake), never a real secret.
	refused []string
	// slow is how long this fake takes to act on a statement, as a real
	// server takes time to run one; refuse answers a statement that begins
	// with a key with that error instead of running it. Both are set before
	// the first connection.
	slow   time.Duration
	refuse map[string]string
}

// logRefusalsOnFailure prints, when the test has failed, every login the fake
// refused and every statement it was sent.
func (f *fakePGProvisioner) logRefusalsOnFailure(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		t.Logf("--- fake provisioner: %d refused login(s), %d statement(s) ---", len(f.refused), len(f.queries))
		for _, r := range f.refused {
			t.Logf("  refused: %s", r)
		}
		for _, q := range f.queries {
			t.Logf("  statement: %s", q)
		}
	})
}

func startFakePGProvisioner(t *testing.T, provisionerUser string) *fakePGProvisioner {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakePGProvisioner{addr: ln.Addr().String(), creds: map[string]string{provisionerUser: provisionerSecret}}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakePGProvisioner) serve(conn net.Conn) {
	defer conn.Close()
	be := pgproto3.NewBackend(conn, conn)
	var user string
	for started := false; !started; {
		msg, err := be.ReceiveStartupMessage()
		if err != nil {
			return
		}
		switch m := msg.(type) {
		case *pgproto3.SSLRequest, *pgproto3.GSSEncRequest:
			if _, err := conn.Write([]byte{'N'}); err != nil {
				return
			}
		case *pgproto3.StartupMessage:
			user = m.Parameters["user"]
			started = true
		default:
			return
		}
	}
	be.Send(&pgproto3.AuthenticationCleartextPassword{})
	if be.Flush() != nil {
		return
	}
	if be.SetAuthType(pgproto3.AuthTypeCleartextPassword) != nil {
		return
	}
	m, err := be.Receive()
	if err != nil {
		return
	}
	pw, ok := m.(*pgproto3.PasswordMessage)
	if !ok {
		return
	}
	f.mu.Lock()
	want, known := f.creds[user]
	if !known || pw.Password != want {
		f.refused = append(f.refused, fmt.Sprintf("user:%q known:%t sent:%q held:%q roles:%d created:%q dropped:%q",
			user, known, pw.Password, want, len(f.creds), f.createdRole, f.droppedRole))
	}
	f.mu.Unlock()
	if !known || pw.Password != want {
		be.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28P01", Message: "password authentication failed"})
		_ = be.Flush()
		return
	}
	be.Send(&pgproto3.AuthenticationOk{})
	be.Send(&pgproto3.ParameterStatus{Name: "server_version", Value: "16.0"})
	be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 2}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if be.Flush() != nil {
		return
	}
	for {
		m, err := be.Receive()
		if err != nil {
			return
		}
		switch msg := m.(type) {
		case *pgproto3.Query:
			f.mu.Lock()
			slow, refusal := f.slow, ""
			for prefix, why := range f.refuse {
				if strings.HasPrefix(msg.String, prefix) {
					refusal = why
				}
			}
			f.mu.Unlock()
			time.Sleep(slow)
			if refusal != "" {
				f.mu.Lock()
				f.queries = append(f.queries, msg.String)
				f.mu.Unlock()
				be.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "42501", Message: refusal})
				be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
				if be.Flush() != nil {
					return
				}
				continue
			}
			f.mu.Lock()
			f.queries = append(f.queries, msg.String)
			if mm := createRoleRE.FindStringSubmatch(msg.String); mm != nil {
				f.creds[mm[1]] = mm[2]
				f.createdRole = mm[1]
			}
			if mm := dropRoleRE.FindStringSubmatch(msg.String); mm != nil {
				delete(f.creds, mm[1])
				f.droppedRole = mm[1]
			}
			f.mu.Unlock()
			be.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
			be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			if be.Flush() != nil {
				return
			}
		case *pgproto3.Terminate:
			return
		}
	}
}

func (f *fakePGProvisioner) state() (queries []string, created, dropped string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.queries...), f.createdRole, f.droppedRole
}

// seedZSPTarget creates a postgres target with two credentials: a real
// password credential flagged Provisioner, and a db_zsp credential (no
// stored secret) — the shape Phase 129 requires before a ZSP dial can work.
func seedDBZSPTarget(t *testing.T, st store.Store, v *vault.Vault, addr string, provisionerUser, zspUser string) {
	t.Helper()
	ctx := context.Background()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	target := &store.Target{Name: "pg-zsp-01", Host: host, Port: port, OSType: "linux", Protocol: "postgres"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	prov := &store.Credential{TargetID: target.ID, Username: provisionerUser, SecretType: store.SecretTypePassword, Provisioner: true}
	if err := st.CreateCredential(ctx, prov); err != nil {
		t.Fatal(err)
	}
	enc, err := v.Encrypt(ctx, provisionerSecret, store.CredentialAAD(target.ID, prov.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateCredentialSecretEnc(ctx, prov.ID, enc); err != nil {
		t.Fatal(err)
	}
	zsp := &store.Credential{TargetID: target.ID, Username: zspUser, SecretType: store.SecretTypeDBZSP}
	if err := st.CreateCredential(ctx, zsp); err != nil {
		t.Fatal(err)
	}
}

// waitForAuditDetail polls st (via the shared testutil.WaitFor) for an audit
// row whose detail contains want, up to 2s — teardown runs in the connection
// handler's own defer chain after the client disconnects, so the test cannot
// assume it has landed the instant the client-side connection closes.
func waitForAuditDetail(t *testing.T, st store.Store, action, want string) {
	t.Helper()
	ok := testutil.WaitFor(t, 2*time.Second, func() bool {
		events, err := st.ListAudit(context.Background(), 200)
		if err != nil {
			return false
		}
		for _, e := range events {
			if e.Action == action && strings.Contains(e.Detail, want) {
				return true
			}
		}
		return false
	})
	if !ok {
		t.Fatalf("timed out waiting for audit action %q containing %q", action, want)
	}
}

// TestDBProxyZSPProvisionsAndTearsDownRole proves the end-to-end Zero
// Standing Privilege flow against a real (fake) PostgreSQL wire protocol: the
// operator's session runs its query as a freshly minted role — never the
// provisioner's own credential, never any password vaulted for the db_zsp
// row itself (it has none) — and that role is dropped once the session ends.
func TestDBProxyZSPProvisionsAndTearsDownRole(t *testing.T) {
	st := memstore.New()
	auditOnFailure(t, st)
	v := mustVault(t)
	fake := startFakePGProvisioner(t, "provisioner-admin")
	fake.logRefusalsOnFailure(t)
	seedDBZSPTarget(t, st, v, fake.addr, "provisioner-admin", "zsp-slot")

	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	// No DialTimeout override: NewDB's own default (10s) applies. The 5s this
	// test used to set was an arbitrary tightening, and a test that fails
	// because IT chose a shorter bound than production is testing its own
	// impatience — which is one candidate for the CI flake recorded in
	// PAMv1's roadmap §3d (docs/history/PAMv1-ROADMAP.md), where a loaded runner failed the upstream handshake here and
	// passed on a rerun.
	dbx, err := proxy.NewDB(st, v, resolver, proxy.DBConfig{RecordingDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveDBProxy(t, dbx)

	fe, conn := openDBSession(t, addr, "zsp-slot@pg-zsp-01", "appdb", proxyAPIKey)
	fe.Send(&pgproto3.Query{String: "SELECT 1"})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	waitReady(t, fe)
	fe.Send(&pgproto3.Terminate{})
	_ = fe.Flush()
	conn.Close()

	waitForAuditDetail(t, st, "db.zsp_provisioned", "pg-zsp-01")
	waitForAuditDetail(t, st, "db.zsp_teardown", "pg-zsp-01")

	queries, created, dropped := fake.state()
	if created == "" || !strings.HasPrefix(created, "pamv1_zsp_") {
		t.Fatalf("expected a pamv1_zsp_-prefixed role to be created, got %q", created)
	}
	if dropped != created {
		t.Fatalf("dropped role %q does not match created role %q", dropped, created)
	}
	found := false
	for _, q := range queries {
		if q == "SELECT 1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected the operator's SELECT 1 to reach the upstream, got queries: %v", queries)
	}
	// The provisioner's own password must never be reused as the session's
	// own login — a real session and a provisioning connection are distinct
	// identities, proven by the fact a distinct role name was minted at all
	// (created != "" already established above) rather than the proxy
	// connecting the real session directly as "provisioner-admin".
}

// TestDBProxyZSPNoProvisionerRefused proves a db_zsp target with no
// provisioner credential configured refuses the connection rather than
// guessing which credential to provision with.
func TestDBProxyZSPNoProvisionerRefused(t *testing.T) {
	st := memstore.New()
	auditOnFailure(t, st)
	v := mustVault(t)
	fake := startFakePGProvisioner(t, "unused-provisioner")
	ctx := context.Background()
	host, portStr, _ := net.SplitHostPort(fake.addr)
	port, _ := strconv.Atoi(portStr)
	target := &store.Target{Name: "pg-zsp-bare", Host: host, Port: port, OSType: "linux", Protocol: "postgres"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	zsp := &store.Credential{TargetID: target.ID, Username: "zsp-slot", SecretType: store.SecretTypeDBZSP}
	if err := st.CreateCredential(ctx, zsp); err != nil {
		t.Fatal(err)
	}

	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	// No DialTimeout override: NewDB's own default (10s) applies. The 5s this
	// test used to set was an arbitrary tightening, and a test that fails
	// because IT chose a shorter bound than production is testing its own
	// impatience — which is one candidate for the CI flake recorded in
	// PAMv1's roadmap §3d (docs/history/PAMv1-ROADMAP.md), where a loaded runner failed the upstream handshake here and
	// passed on a rerun.
	dbx, err := proxy.NewDB(st, v, resolver, proxy.DBConfig{RecordingDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveDBProxy(t, dbx)

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fe := pgproto3.NewFrontend(conn, conn)
	fe.Send(&pgproto3.StartupMessage{
		ProtocolVersion: pgproto3.ProtocolVersionNumber,
		Parameters:      map[string]string{"user": "zsp-slot@pg-zsp-bare", "database": "appdb"},
	})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	msg, err := fe.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := msg.(*pgproto3.AuthenticationCleartextPassword); !ok {
		t.Fatalf("expected cleartext-password request, got %T", msg)
	}
	fe.Send(&pgproto3.PasswordMessage{Password: proxyAPIKey})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	msg, err = fe.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := msg.(*pgproto3.ErrorResponse); !ok {
		t.Fatalf("expected the connection to be refused, got %T", msg)
	}
	waitForAuditDetail(t, st, "db.zsp_provision_failed", "pg-zsp-bare")
}

// TestDBProxyZSPAmbiguousProvisionerRefused proves a target with TWO
// provisioner credentials refuses a db_zsp dial rather than guessing which
// one to provision with — ambiguity here must fail closed.
func TestDBProxyZSPAmbiguousProvisionerRefused(t *testing.T) {
	st := memstore.New()
	auditOnFailure(t, st)
	v := mustVault(t)
	fake := startFakePGProvisioner(t, "provisioner-a")
	ctx := context.Background()
	host, portStr, _ := net.SplitHostPort(fake.addr)
	port, _ := strconv.Atoi(portStr)
	target := &store.Target{Name: "pg-zsp-ambig", Host: host, Port: port, OSType: "linux", Protocol: "postgres"}
	if err := st.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"provisioner-a", "provisioner-b"} {
		c := &store.Credential{TargetID: target.ID, Username: u, SecretType: store.SecretTypePassword, Provisioner: true}
		if err := st.CreateCredential(ctx, c); err != nil {
			t.Fatal(err)
		}
		enc, err := v.Encrypt(ctx, provisionerSecret, store.CredentialAAD(target.ID, c.ID))
		if err != nil {
			t.Fatal(err)
		}
		if err := st.UpdateCredentialSecretEnc(ctx, c.ID, enc); err != nil {
			t.Fatal(err)
		}
	}
	zsp := &store.Credential{TargetID: target.ID, Username: "zsp-slot", SecretType: store.SecretTypeDBZSP}
	if err := st.CreateCredential(ctx, zsp); err != nil {
		t.Fatal(err)
	}

	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	// No DialTimeout override: NewDB's own default (10s) applies. The 5s this
	// test used to set was an arbitrary tightening, and a test that fails
	// because IT chose a shorter bound than production is testing its own
	// impatience — which is one candidate for the CI flake recorded in
	// PAMv1's roadmap §3d (docs/history/PAMv1-ROADMAP.md), where a loaded runner failed the upstream handshake here and
	// passed on a rerun.
	dbx, err := proxy.NewDB(st, v, resolver, proxy.DBConfig{RecordingDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	addr := serveDBProxy(t, dbx)

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fe := pgproto3.NewFrontend(conn, conn)
	fe.Send(&pgproto3.StartupMessage{
		ProtocolVersion: pgproto3.ProtocolVersionNumber,
		Parameters:      map[string]string{"user": "zsp-slot@pg-zsp-ambig", "database": "appdb"},
	})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	msg, err := fe.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := msg.(*pgproto3.AuthenticationCleartextPassword); !ok {
		t.Fatalf("expected cleartext-password request, got %T", msg)
	}
	fe.Send(&pgproto3.PasswordMessage{Password: proxyAPIKey})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	msg, err = fe.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := msg.(*pgproto3.ErrorResponse); !ok {
		t.Fatalf("expected the connection to be refused, got %T", msg)
	}
	waitForAuditDetail(t, st, "db.zsp_provision_failed", "pg-zsp-ambig")
}

// zspProxy is a database proxy over a ZSP target on fake, and its address.
func zspProxy(t *testing.T, st store.Store, fake *fakePGProvisioner) string {
	t.Helper()
	v := mustVault(t)
	seedDBZSPTarget(t, st, v, fake.addr, "provisioner-admin", "zsp-slot")
	resolver, err := auth.NewResolver(st, proxyAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	dbx, err := proxy.NewDB(st, v, resolver, proxy.DBConfig{RecordingDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return serveDBProxy(t, dbx)
}

// TestDBZSPWaitsForTheRoleToExist is the cause of a failure this package's
// ZSP test showed twice in CI (2026-12-14 and 2026-12-15), found from what
// the fake printed the second time: a login refused for a role it had never
// been asked to create, and no statement received at all. The proxy sent
// CREATE ROLE and took the first ReadyForQuery it read as the statement's
// end. That one is the sign-in's own, which a server sends before it has
// read anything, so the proxy went on to log in as a role the server had not
// made yet, and won the race almost every time against a fake that answers
// at once. Here the server takes a moment to run a statement, as a real one
// does, and the session must still open.
func TestDBZSPWaitsForTheRoleToExist(t *testing.T) {
	st := memstore.New()
	auditOnFailure(t, st)
	fake := startFakePGProvisioner(t, "provisioner-admin")
	fake.logRefusalsOnFailure(t)
	fake.slow = 150 * time.Millisecond
	addr := zspProxy(t, st, fake)

	fe, conn := openDBSession(t, addr, "zsp-slot@pg-zsp-01", "appdb", proxyAPIKey)
	fe.Send(&pgproto3.Query{String: "SELECT 1"})
	if err := fe.Flush(); err != nil {
		t.Fatal(err)
	}
	waitReady(t, fe)
	fe.Send(&pgproto3.Terminate{})
	_ = fe.Flush()
	conn.Close()
	waitForAuditDetail(t, st, "db.zsp_teardown", "pg-zsp-01")
	if _, created, dropped := fake.state(); created == "" || dropped != created {
		t.Fatalf("created %q, dropped %q", created, dropped)
	}
}

// TestDBZSPReadsWhatTheDatabaseAnswered: the same defect read a statement's
// failure as its success. A provisioner that may not create roles refuses
// the session, on record with the database's reason, and no login as a role
// that does not exist is tried. And a role the database would not drop is a
// failed teardown on record, not a teardown: the role is still there until
// its own expiry, and the trail must not say it is gone.
func TestDBZSPReadsWhatTheDatabaseAnswered(t *testing.T) {
	t.Run("a refused CREATE ROLE refuses the session", func(t *testing.T) {
		st := memstore.New()
		auditOnFailure(t, st)
		fake := startFakePGProvisioner(t, "provisioner-admin")
		fake.logRefusalsOnFailure(t)
		fake.refuse = map[string]string{"CREATE ROLE": "permission denied to create role"}
		addr := zspProxy(t, st, fake)

		conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fe := pgproto3.NewFrontend(conn, conn)
		fe.Send(&pgproto3.StartupMessage{ProtocolVersion: pgproto3.ProtocolVersionNumber, Parameters: map[string]string{"user": "zsp-slot@pg-zsp-01", "database": "appdb"}})
		if err := fe.Flush(); err != nil {
			t.Fatal(err)
		}
		if _, err := fe.Receive(); err != nil {
			t.Fatal(err)
		}
		fe.Send(&pgproto3.PasswordMessage{Password: proxyAPIKey})
		if err := fe.Flush(); err != nil {
			t.Fatal(err)
		}
		msg, err := fe.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if e, ok := msg.(*pgproto3.ErrorResponse); !ok || !strings.Contains(e.Message, "provisioning failed") {
			t.Fatalf("expected the session to be refused for its provisioning, got %#v", msg)
		}
		waitForAuditDetail(t, st, "db.zsp_provision_failed", "permission denied to create role")
		if auditHas(t, st, "db.zsp_provisioned") {
			t.Fatal("a role the database refused to create is on record as provisioned")
		}
		fake.mu.Lock()
		refused := append([]string(nil), fake.refused...)
		fake.mu.Unlock()
		if len(refused) != 0 {
			t.Fatalf("the proxy tried to log in as a role that was never made: %v", refused)
		}
	})
	t.Run("a refused DROP ROLE is a failed teardown", func(t *testing.T) {
		st := memstore.New()
		auditOnFailure(t, st)
		fake := startFakePGProvisioner(t, "provisioner-admin")
		fake.logRefusalsOnFailure(t)
		fake.refuse = map[string]string{"DROP ROLE": "role cannot be dropped because some objects depend on it"}
		addr := zspProxy(t, st, fake)

		fe, conn := openDBSession(t, addr, "zsp-slot@pg-zsp-01", "appdb", proxyAPIKey)
		fe.Send(&pgproto3.Terminate{})
		_ = fe.Flush()
		conn.Close()
		waitForAuditDetail(t, st, "db.zsp_teardown_failed", "some objects depend on it")
		if auditHas(t, st, "db.zsp_teardown") {
			t.Fatal("a role the database would not drop is on record as dropped")
		}
	})
}
